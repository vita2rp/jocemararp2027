/*
 * KeyAll - Busca por Hash160 exato usando PRODUTO CARTESIANO prefixo x sufixo
 * GPUEngine_KeyAll.cu
 *
 * Reutiliza os headers otimizados do VanitySearch:
 *   GPUGroup.h   -> GRP_SIZE
 *   GPUMath.h    -> aritmetica modular 256-bit com PTX inline, HSIZE
 *   GPUHash.h    -> SHA256 + RIPEMD160 na GPU
 * Substitui GPUCompute.h por GPUCompute_KeyAll.h (produto cartesiano).
 */

// Workaround para NVCC + glibc recente: desabilita fortified functions
#ifdef __CUDACC__
#undef _FORTIFY_SOURCE
#define _FORTIFY_SOURCE 0
#endif

#ifndef WIN64
#include <unistd.h>
#include <stdio.h>
#include <sched.h>
#endif

#if defined(_MSC_VER)
#include <intrin.h>
#endif

#include "GPUEngine_KeyAll.h"
#include <cuda.h>
#include <cuda_runtime.h>
#include <stdint.h>

// Headers do VanitySearch reutilizados sem modificacao
#include "GPU/GPUGroup.h"
#include "GPU/GPUMath.h"
#include "GPU/GPUHash.h"

// Kernel do produto cartesiano (local)
#include "GPUCompute_KeyAll.h"

#include "Timer.h"

// -----------------------------------------------------------------------------------------
static inline void WaitForCudaEvent(cudaEvent_t evt) {
    int spin = 0;
    while (cudaEventQuery(evt) == cudaErrorNotReady) {
        if (spin < 1000) {
#if defined(_MSC_VER)
            _mm_pause();
#elif defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
            asm volatile("pause" ::: "memory");
#endif
            spin++;
        } else if (spin < 10000) {
#ifdef WIN64
            SwitchToThread();
#else
            sched_yield();
#endif
            spin++;
        } else {
            Timer::SleepMillis(1);
        }
    }
}

// -----------------------------------------------------------------------------------------
static int _ConvertSMVer2Cores(int major, int minor) {
    typedef struct { int SM; int Cores; } sSMtoCores;
    sSMtoCores nGpuArchCoresPerSM[] = {
        {0x30, 192}, {0x32, 192}, {0x35, 192}, {0x37, 192},
        {0x50, 128}, {0x52, 128}, {0x53, 128},
        {0x60,  64}, {0x61, 128}, {0x62, 128},
        {0x70,  64}, {0x72,  64}, {0x75,  64},
        {0x80,  64}, {0x86, 128}, {0x87, 128},
        {0x89, 128}, {0x90, 128},
        {-1, -1}
    };
    int index = 0;
    while (nGpuArchCoresPerSM[index].SM != -1) {
        if (nGpuArchCoresPerSM[index].SM == ((major << 4) + minor))
            return nGpuArchCoresPerSM[index].Cores;
        index++;
    }
    return 128;
}

// -----------------------------------------------------------------------------------------
// Kernel principal
// -----------------------------------------------------------------------------------------
#define KA_MAX_TPB   128
#ifndef KA_MIN_BPSM
#define KA_MIN_BPSM  4
#endif
__global__ void __launch_bounds__(KA_MAX_TPB, KA_MIN_BPSM)
comp_keys_keyall(uint64_t *__restrict__ keys, uint32_t maxFound,
                 uint32_t *__restrict__ found) {
    int xPtr = (blockIdx.x * blockDim.x) * 8;
    int yPtr = xPtr + 4 * blockDim.x;
    ComputeKeysKeyAll(keys + xPtr, keys + yPtr, maxFound, found);
}

// -----------------------------------------------------------------------------------------
GPUEngineKeyAll::GPUEngineKeyAll(int nbThreadGroup, int nbThreadPerGroup,
                                 int gpuId, uint32_t maxFound)
{
    initialised      = false;
    lostWarning      = false;
    activeBuf        = 0;
    hasPipelinedNext = false;
    kernelInFlight   = false;
    streamCompute    = nullptr;
    streamCopy       = nullptr;
    nbPrefix         = 0;
    nbGroup          = 0;

    for (int b = 0; b < 2; b++) {
        inputKey[b]        = nullptr;
        inputKeyPinned[b]  = nullptr;
        outputBuf[b]       = nullptr;
        outputBufPinned[b] = nullptr;
        evtCopyDone[b]     = nullptr;
        evtKernelDone[b]   = nullptr;
    }

    if (nbThreadPerGroup > KA_MAX_TPB) nbThreadPerGroup = KA_MAX_TPB;
    if (nbThreadPerGroup < 32)         nbThreadPerGroup = 32;

    this->nbThreadPerGroup = nbThreadPerGroup;
    this->maxFound         = maxFound;

    cudaError_t err = cudaSetDevice(gpuId);
    if (err != cudaSuccess) {
        printf("GPUEngineKeyAll: cudaSetDevice(%d): %s\n", gpuId, cudaGetErrorString(err));
        return;
    }

    cudaDeviceProp prop;
    cudaGetDeviceProperties(&prop, gpuId);

    if (nbThreadGroup == -1) {
        int factor;
        if (prop.major >= 6) {          // Pascal (10xx) / Turing / Ampere+
            factor = 8;
        } else {                        // arquiteturas antigas (Kepler/Maxwell)
            factor = 4;
        }
        nbThreadGroup = prop.multiProcessorCount * factor;
    }

    this->nbThread   = nbThreadGroup * nbThreadPerGroup;
    this->outputSize = (maxFound * KA_ITEM_SIZE + 4);

    char tmp[512];
    sprintf(tmp, "GPU #%d %s (%dx%d cores) Grid(%dx%d)",
        gpuId, prop.name,
        prop.multiProcessorCount, _ConvertSMVer2Cores(prop.major, prop.minor),
        nbThread / nbThreadPerGroup, nbThreadPerGroup);
    deviceName = std::string(tmp);

    cudaDeviceSetCacheConfig(cudaFuncCachePreferL1);
    cudaDeviceSetLimit(cudaLimitStackSize, 8192);

    // Streams assincronos nao-bloqueantes
    err = cudaStreamCreateWithFlags(&streamCompute, cudaStreamNonBlocking);
    if (err != cudaSuccess) {
        printf("GPUEngineKeyAll: cudaStreamCreateWithFlags streamCompute: %s\n", cudaGetErrorString(err));
        return;
    }
    err = cudaStreamCreateWithFlags(&streamCopy, cudaStreamNonBlocking);
    if (err != cudaSuccess) {
        printf("GPUEngineKeyAll: cudaStreamCreateWithFlags streamCopy: %s\n", cudaGetErrorString(err));
        return;
    }

    // Buffers duplos (ping-pong) e eventos persistentes sem overhead de medicao de tempo
    for (int b = 0; b < 2; b++) {
        err = cudaEventCreateWithFlags(&evtCopyDone[b], cudaEventDisableTiming);
        if (err != cudaSuccess) {
            printf("GPUEngineKeyAll: cudaEventCreateWithFlags evtCopyDone[%d]: %s\n", b, cudaGetErrorString(err));
            return;
        }
        err = cudaEventCreateWithFlags(&evtKernelDone[b], cudaEventDisableTiming);
        if (err != cudaSuccess) {
            printf("GPUEngineKeyAll: cudaEventCreateWithFlags evtKernelDone[%d]: %s\n", b, cudaGetErrorString(err));
            return;
        }

        err = cudaMalloc((void **)&inputKey[b], (size_t)nbThread * 32 * 2);
        if (err != cudaSuccess) {
            printf("GPUEngineKeyAll: cudaMalloc inputKey[%d]: %s\n", b, cudaGetErrorString(err));
            return;
        }
        err = cudaHostAlloc(&inputKeyPinned[b], (size_t)nbThread * 32 * 2,
                            cudaHostAllocWriteCombined | cudaHostAllocMapped);
        if (err != cudaSuccess) {
            printf("GPUEngineKeyAll: cudaHostAlloc inputKeyPinned[%d]: %s\n", b, cudaGetErrorString(err));
            return;
        }

        err = cudaMalloc((void **)&outputBuf[b], outputSize);
        if (err != cudaSuccess) {
            printf("GPUEngineKeyAll: cudaMalloc outputBuf[%d]: %s\n", b, cudaGetErrorString(err));
            return;
        }
        err = cudaHostAlloc(&outputBufPinned[b], outputSize, cudaHostAllocMapped);
        if (err != cudaSuccess) {
            printf("GPUEngineKeyAll: cudaHostAlloc outputBufPinned[%d]: %s\n", b, cudaGetErrorString(err));
            return;
        }
    }

    initialised = true;
}

// -----------------------------------------------------------------------------------------
GPUEngineKeyAll::~GPUEngineKeyAll() {
    if (streamCompute) cudaStreamSynchronize(streamCompute);
    if (streamCopy)    cudaStreamSynchronize(streamCopy);

    for (int b = 0; b < 2; b++) {
        if (inputKey[b])        cudaFree(inputKey[b]);
        if (inputKeyPinned[b])  cudaFreeHost(inputKeyPinned[b]);
        if (outputBuf[b])       cudaFree(outputBuf[b]);
        if (outputBufPinned[b]) cudaFreeHost(outputBufPinned[b]);
        if (evtCopyDone[b])     cudaEventDestroy(evtCopyDone[b]);
        if (evtKernelDone[b])   cudaEventDestroy(evtKernelDone[b]);
    }

    if (streamCompute) cudaStreamDestroy(streamCompute);
    if (streamCopy)    cudaStreamDestroy(streamCopy);
}

// -----------------------------------------------------------------------------------------
void GPUEngineKeyAll::SetTargetHash(const uint8_t *hash160) {
    cudaError_t err = cudaMemcpyToSymbol(_targetHash, hash160, 20);
    if (err != cudaSuccess)
        printf("GPUEngineKeyAll: SetTargetHash: %s\n", cudaGetErrorString(err));
}

// -----------------------------------------------------------------------------------------
// SetCartesianParams
// Envia para a GPU a tabela de multiplos do passo D e os parametros do range
// de prefixos.
// -----------------------------------------------------------------------------------------
bool GPUEngineKeyAll::SetCartesianParams(Point *table, Point &tGroup, Point &tSuffix,
                                        uint32_t nbPrefixIn)
{
    if (!initialised) return false;

    if (KA_TABLE_SIZE != (HSIZE + 1)) {
        printf("GPUEngineKeyAll: tamanho de tabela inconsistente (%d != %d)\n",
               KA_TABLE_SIZE, HSIZE + 1);
        return false;
    }

    nbPrefix = nbPrefixIn;
    nbGroup  = (nbPrefix + GRP_SIZE - 1) / GRP_SIZE;   // ceil

    static uint64_t hostTx[KA_TABLE_SIZE][4];
    static uint64_t hostTy[KA_TABLE_SIZE][4];

    for (int i = 0; i < KA_TABLE_SIZE; i++) {
        for (int l = 0; l < 4; l++) {
            hostTx[i][l] = table[i].x.bits64[l];
            hostTy[i][l] = table[i].y.bits64[l];
        }
    }

    cudaError_t err;

    err = cudaMemcpyToSymbol(_Tx, hostTx, sizeof(hostTx));
    if (err != cudaSuccess) {
        printf("GPUEngineKeyAll: SetCartesianParams _Tx: %s\n", cudaGetErrorString(err));
        return false;
    }
    err = cudaMemcpyToSymbol(_Ty, hostTy, sizeof(hostTy));
    if (err != cudaSuccess) {
        printf("GPUEngineKeyAll: SetCartesianParams _Ty: %s\n", cudaGetErrorString(err));
        return false;
    }

    err = cudaMemcpyToSymbol(_T2x, tGroup.x.bits64, 32);
    if (err != cudaSuccess) {
        printf("GPUEngineKeyAll: SetCartesianParams _T2x: %s\n", cudaGetErrorString(err));
        return false;
    }
    err = cudaMemcpyToSymbol(_T2y, tGroup.y.bits64, 32);
    if (err != cudaSuccess) {
        printf("GPUEngineKeyAll: SetCartesianParams _T2y: %s\n", cudaGetErrorString(err));
        return false;
    }

    err = cudaMemcpyToSymbol(_Sx, tSuffix.x.bits64, 32);
    if (err != cudaSuccess) {
        printf("GPUEngineKeyAll: SetCartesianParams _Sx: %s\n", cudaGetErrorString(err));
        return false;
    }
    err = cudaMemcpyToSymbol(_Sy, tSuffix.y.bits64, 32);
    if (err != cudaSuccess) {
        printf("GPUEngineKeyAll: SetCartesianParams _Sy: %s\n", cudaGetErrorString(err));
        return false;
    }

    err = cudaMemcpyToSymbol(_nbPrefix, &nbPrefix, sizeof(uint32_t));
    if (err != cudaSuccess) {
        printf("GPUEngineKeyAll: SetCartesianParams _nbPrefix: %s\n", cudaGetErrorString(err));
        return false;
    }
    err = cudaMemcpyToSymbol(_nbGroup, &nbGroup, sizeof(uint32_t));
    if (err != cudaSuccess) {
        printf("GPUEngineKeyAll: SetCartesianParams _nbGroup: %s\n", cudaGetErrorString(err));
        return false;
    }

    uint32_t defBPL = 1;
    err = cudaMemcpyToSymbol(_blocksPerLaunch, &defBPL, sizeof(uint32_t));
    if (err != cudaSuccess) {
        printf("GPUEngineKeyAll: SetCartesianParams _blocksPerLaunch: %s\n", cudaGetErrorString(err));
        return false;
    }

    return true;
}

// -----------------------------------------------------------------------------------------
bool GPUEngineKeyAll::SetBlocksPerLaunch(uint32_t n) {
    if (!initialised) return false;
    if (n < 1) n = 1;
    cudaError_t err = cudaMemcpyToSymbol(_blocksPerLaunch, &n, sizeof(uint32_t));
    if (err != cudaSuccess) {
        printf("GPUEngineKeyAll: SetBlocksPerLaunch: %s\n", cudaGetErrorString(err));
        return false;
    }
    return true;
}

// -----------------------------------------------------------------------------------------
// SetKeys
// Formata e carrega a primeira wave no buffer 0 e lanca no streamCompute.
// -----------------------------------------------------------------------------------------
bool GPUEngineKeyAll::SetKeys(Point *p) {
    if (!initialised) return false;

    activeBuf        = 0;
    hasPipelinedNext = false;
    kernelInFlight   = true;

    for (int i = 0; i < nbThread; i += nbThreadPerGroup) {
        for (int j = 0; j < nbThreadPerGroup; j++) {
            inputKeyPinned[0][8*i + j + 0*nbThreadPerGroup] = p[i+j].x.bits64[0];
            inputKeyPinned[0][8*i + j + 1*nbThreadPerGroup] = p[i+j].x.bits64[1];
            inputKeyPinned[0][8*i + j + 2*nbThreadPerGroup] = p[i+j].x.bits64[2];
            inputKeyPinned[0][8*i + j + 3*nbThreadPerGroup] = p[i+j].x.bits64[3];
            inputKeyPinned[0][8*i + j + 4*nbThreadPerGroup] = p[i+j].y.bits64[0];
            inputKeyPinned[0][8*i + j + 5*nbThreadPerGroup] = p[i+j].y.bits64[1];
            inputKeyPinned[0][8*i + j + 6*nbThreadPerGroup] = p[i+j].y.bits64[2];
            inputKeyPinned[0][8*i + j + 7*nbThreadPerGroup] = p[i+j].y.bits64[3];
        }
    }

    cudaError_t err = cudaMemcpyAsync(inputKey[0], inputKeyPinned[0],
                                      (size_t)nbThread * 32 * 2,
                                      cudaMemcpyHostToDevice, streamCompute);
    if (err != cudaSuccess) {
        printf("GPUEngineKeyAll: SetKeys memcpy: %s\n", cudaGetErrorString(err));
        return false;
    }

    return callKernel();
}

// -----------------------------------------------------------------------------------------
// PreloadKeysAsync
// Formata os pontos do proximo bloco no buffer pinned inativo e dispara transferencia
// assincrona DMA via PCIe pelo streamCopy, em paralelo a execucao do kernel no streamCompute.
// -----------------------------------------------------------------------------------------
bool GPUEngineKeyAll::PreloadKeysAsync(Point *p) {
    if (!initialised) return false;
    int nextBuf = 1 - activeBuf;

    for (int i = 0; i < nbThread; i += nbThreadPerGroup) {
        for (int j = 0; j < nbThreadPerGroup; j++) {
            inputKeyPinned[nextBuf][8*i + j + 0*nbThreadPerGroup] = p[i+j].x.bits64[0];
            inputKeyPinned[nextBuf][8*i + j + 1*nbThreadPerGroup] = p[i+j].x.bits64[1];
            inputKeyPinned[nextBuf][8*i + j + 2*nbThreadPerGroup] = p[i+j].x.bits64[2];
            inputKeyPinned[nextBuf][8*i + j + 3*nbThreadPerGroup] = p[i+j].x.bits64[3];
            inputKeyPinned[nextBuf][8*i + j + 4*nbThreadPerGroup] = p[i+j].y.bits64[0];
            inputKeyPinned[nextBuf][8*i + j + 5*nbThreadPerGroup] = p[i+j].y.bits64[1];
            inputKeyPinned[nextBuf][8*i + j + 6*nbThreadPerGroup] = p[i+j].y.bits64[2];
            inputKeyPinned[nextBuf][8*i + j + 7*nbThreadPerGroup] = p[i+j].y.bits64[3];
        }
    }

    cudaError_t err = cudaMemcpyAsync(inputKey[nextBuf], inputKeyPinned[nextBuf],
                                      (size_t)nbThread * 32 * 2,
                                      cudaMemcpyHostToDevice, streamCopy);
    if (err != cudaSuccess) {
        printf("GPUEngineKeyAll: PreloadKeysAsync memcpy: %s\n", cudaGetErrorString(err));
        return false;
    }

    err = cudaEventRecord(evtCopyDone[nextBuf], streamCopy);
    if (err != cudaSuccess) {
        printf("GPUEngineKeyAll: PreloadKeysAsync evtRecord: %s\n", cudaGetErrorString(err));
        return false;
    }

    return true;
}

// -----------------------------------------------------------------------------------------
// LaunchNextPipelined
// Enfileira o proximo kernel no streamCompute sincronizado com evtCopyDone do streamCopy.
// A GPU comuta para o proximo kernel imediatamente ao terminar o atual, sem depender
// da CPU nem sofrer latencias do OS.
// -----------------------------------------------------------------------------------------
bool GPUEngineKeyAll::LaunchNextPipelined() {
    if (!initialised) return false;
    int nextBuf = 1 - activeBuf;

    cudaError_t err = cudaStreamWaitEvent(streamCompute, evtCopyDone[nextBuf], 0);
    if (err != cudaSuccess) {
        printf("GPUEngineKeyAll: cudaStreamWaitEvent: %s\n", cudaGetErrorString(err));
        return false;
    }

    err = cudaMemsetAsync(outputBuf[nextBuf], 0, 4, streamCompute);
    if (err != cudaSuccess) {
        printf("GPUEngineKeyAll: LaunchNextPipelined memset: %s\n", cudaGetErrorString(err));
        return false;
    }

    comp_keys_keyall<<<nbThread / nbThreadPerGroup, nbThreadPerGroup, 0, streamCompute>>>(
        inputKey[nextBuf], maxFound, outputBuf[nextBuf]);

    err = cudaGetLastError();
    if (err != cudaSuccess) {
        printf("GPUEngineKeyAll: LaunchNextPipelined kernel: %s\n", cudaGetErrorString(err));
        return false;
    }

    err = cudaMemcpyAsync(outputBufPinned[nextBuf], outputBuf[nextBuf], 4,
                          cudaMemcpyDeviceToHost, streamCompute);
    if (err != cudaSuccess) {
        printf("GPUEngineKeyAll: LaunchNextPipelined D2H count: %s\n", cudaGetErrorString(err));
        return false;
    }

    err = cudaEventRecord(evtKernelDone[nextBuf], streamCompute);
    if (err != cudaSuccess) {
        printf("GPUEngineKeyAll: LaunchNextPipelined evtRecord: %s\n", cudaGetErrorString(err));
        return false;
    }

    hasPipelinedNext = true;
    kernelInFlight   = true;
    return true;
}

// -----------------------------------------------------------------------------------------
bool GPUEngineKeyAll::callKernel() {
    cudaError_t err = cudaMemsetAsync(outputBuf[activeBuf], 0, 4, streamCompute);
    if (err != cudaSuccess) {
        printf("GPUEngineKeyAll: callKernel memset: %s\n", cudaGetErrorString(err));
        return false;
    }

    comp_keys_keyall<<<nbThread / nbThreadPerGroup, nbThreadPerGroup, 0, streamCompute>>>(
        inputKey[activeBuf], maxFound, outputBuf[activeBuf]);

    err = cudaGetLastError();
    if (err != cudaSuccess) {
        printf("GPUEngineKeyAll: Kernel: %s\n", cudaGetErrorString(err));
        return false;
    }

    err = cudaMemcpyAsync(outputBufPinned[activeBuf], outputBuf[activeBuf], 4,
                          cudaMemcpyDeviceToHost, streamCompute);
    if (err != cudaSuccess) {
        printf("GPUEngineKeyAll: callKernel D2H count: %s\n", cudaGetErrorString(err));
        return false;
    }

    err = cudaEventRecord(evtKernelDone[activeBuf], streamCompute);
    if (err != cudaSuccess) {
        printf("GPUEngineKeyAll: callKernel evtRecord: %s\n", cudaGetErrorString(err));
        return false;
    }

    return true;
}

// -----------------------------------------------------------------------------------------
// Launch (modo sequencial)
// -----------------------------------------------------------------------------------------
bool GPUEngineKeyAll::Launch(std::vector<KA_ITEM> &found, bool spinWait) {
    found.clear();
    if (!initialised) return false;

    if (spinWait) {
        cudaMemcpy(outputBufPinned[activeBuf], outputBuf[activeBuf], outputSize, cudaMemcpyDeviceToHost);
    } else {
        WaitForCudaEvent(evtKernelDone[activeBuf]);
    }

    cudaError_t err = cudaGetLastError();
    if (err != cudaSuccess) {
        printf("GPUEngineKeyAll: Launch (wait): %s\n", cudaGetErrorString(err));
        return false;
    }

    uint32_t nbFound = outputBufPinned[activeBuf][0];

    if (nbFound > maxFound) {
        if (!lostWarning) {
            printf("\n[AVISO] %u resultados perdidos! Use -m maior ou menos threads.\n",
                   nbFound - maxFound);
            lostWarning = true;
        }
        nbFound = maxFound;
    }

    if (nbFound > 0) {
        cudaMemcpy(outputBufPinned[activeBuf], outputBuf[activeBuf],
                   nbFound * KA_ITEM_SIZE + 4, cudaMemcpyDeviceToHost);

        for (uint32_t i = 0; i < nbFound; i++) {
            uint32_t *ptr = outputBufPinned[activeBuf] + (i * KA_ITEM_SIZE32 + 1);
            KA_ITEM it;
            it.thId      = ptr[0];
            it.prefixOff = ptr[1];
            it.mode      = (ptr[2] != 0);
            it.subBlock  = ptr[3];
            it.hash      = (uint8_t *)(ptr + 4);
            found.push_back(it);
        }
    }

    return callKernel();
}

// -----------------------------------------------------------------------------------------
// LaunchRead
// Coleta os resultados do kernel ativo. Se houver um proximo kernel enfileirado
// pelo LaunchNextPipelined, comuta activeBuf para o proximo.
// -----------------------------------------------------------------------------------------
bool GPUEngineKeyAll::LaunchRead(std::vector<KA_ITEM> &found) {
    found.clear();
    if (!initialised) return false;

    WaitForCudaEvent(evtKernelDone[activeBuf]);

    cudaError_t err = cudaGetLastError();
    if (err != cudaSuccess) {
        printf("GPUEngineKeyAll: LaunchRead (wait): %s\n", cudaGetErrorString(err));
        return false;
    }

    uint32_t nbFound = outputBufPinned[activeBuf][0];
    if (nbFound > maxFound) {
        if (!lostWarning) {
            printf("\n[AVISO] %u resultados perdidos! Use -m maior ou menos threads.\n",
                   nbFound - maxFound);
            lostWarning = true;
        }
        nbFound = maxFound;
    }

    if (nbFound > 0) {
        cudaMemcpy(outputBufPinned[activeBuf], outputBuf[activeBuf],
                   nbFound * KA_ITEM_SIZE + 4, cudaMemcpyDeviceToHost);

        for (uint32_t i = 0; i < nbFound; i++) {
            uint32_t *ptr = outputBufPinned[activeBuf] + (i * KA_ITEM_SIZE32 + 1);
            KA_ITEM it;
            it.thId      = ptr[0];
            it.prefixOff = ptr[1];
            it.mode      = (ptr[2] != 0);
            it.subBlock  = ptr[3];
            it.hash      = (uint8_t *)(ptr + 4);
            found.push_back(it);
        }
    }

    if (hasPipelinedNext) {
        activeBuf = 1 - activeBuf;
        hasPipelinedNext = false;
        kernelInFlight   = true;
    } else {
        kernelInFlight   = false;
    }

    return true;
}

// -----------------------------------------------------------------------------------------
int      GPUEngineKeyAll::GetNbThread()       { return nbThread; }
int      GPUEngineKeyAll::GetGroupSize()      { return GRP_SIZE; }
uint32_t GPUEngineKeyAll::GetPrefixPerCall()  { return nbGroup * GRP_SIZE; }

// -----------------------------------------------------------------------------------------
void GPUEngineKeyAll::PrintCudaInfo() {
    int deviceCount = 0;
    cudaError_t err = cudaGetDeviceCount(&deviceCount);
    if (err != cudaSuccess) {
        printf("GPUEngineKeyAll: cudaGetDeviceCount: %s\n", cudaGetErrorString(err));
        return;
    }
    if (deviceCount == 0) {
        printf("Nenhum dispositivo CUDA disponivel.\n");
        return;
    }
    for (int i = 0; i < deviceCount; i++) {
        cudaDeviceProp prop;
        cudaGetDeviceProperties(&prop, i);
        printf("GPU #%d: %s (%dx%d cores) Cap %d.%d  VRAM %.1f MB\n",
            i, prop.name,
            prop.multiProcessorCount, _ConvertSMVer2Cores(prop.major, prop.minor),
            prop.major, prop.minor,
            (double)prop.totalGlobalMem / 1048576.0);
    }
}
