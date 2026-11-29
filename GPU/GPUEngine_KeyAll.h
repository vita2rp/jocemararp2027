/*
 * KeyAll - Busca por Hash160 exato usando PRODUTO CARTESIANO prefixo x sufixo
 * GPUEngine_KeyAll.h
 *
 * Cada thread da GPU recebe UM sufixo e cruza esse sufixo contra TODOS os
 * prefixos do intervalo (chave = prefixo * D + sufixo).
 */

#ifndef GPUENGINE_KEYALL_H
#define GPUENGINE_KEYALL_H

#include <vector>
#include <string>
#include <cuda.h>
#include <cuda_runtime.h>

#if defined(__has_include)
  #if __has_include("SECP256k1.h")
    #include "SECP256k1.h"
  #elif __has_include("../SECP256k1.h")
    #include "../SECP256k1.h"
  #elif __has_include("../../SECP256k1.h")
    #include "../../SECP256k1.h"
  #else
    #include "SECP256k1.h"
  #endif
#else
  #include "SECP256k1.h"
#endif

// Numero de pontos por grupo na GPU (espelha GRP_SIZE de GPUGroup.h)
#define KA_GRP_SIZE 1024

// Numero de entradas da tabela de multiplos de D (= GRP_SIZE/2)
#define KA_TABLE_SIZE (KA_GRP_SIZE / 2)

// Tamanho de um item de resultado no buffer de saida
// Layout: [thId] [prefixOff] [mode] [subBlock] [h0] [h1] [h2] [h3] = 8 x uint32 = 32 bytes
#define KA_ITEM_SIZE   32
#define KA_ITEM_SIZE32 8

// Resultado retornado pela GPU
typedef struct {
    uint32_t thId;       // thread que encontrou
    uint32_t prefixOff;  // indice do prefixo relativo a prefixStart
    uint32_t subBlock;   // sub-bloco de sufixo dentro do lancamento (geracao continua)
    uint8_t *hash;       // ponteiro para os bytes do Hash160 encontrado
    bool     mode;       // true = chave publica comprimida
} KA_ITEM;

class GPUEngineKeyAll {

public:

    GPUEngineKeyAll(int nbThreadGroup, int nbThreadPerGroup, int gpuId, uint32_t maxFound);
    ~GPUEngineKeyAll();

    // Carrega o hash160 alvo (20 bytes) na constant memory
    void SetTargetHash(const uint8_t *hash160);

    // Carrega os parametros do produto cartesiano:
    //   table    : KA_TABLE_SIZE pontos, table[i] = (i+1) * D * G
    //   tGroup   : GRP_SIZE * D * G   (avanco de um grupo de prefixos)
    //   tSuffix  : nbThread * G       (avanco de sufixo por thread)
    //   nbPrefix : quantidade de prefixos validos
    // Retorna false em erro CUDA.
    bool SetCartesianParams(Point *table, Point &tGroup, Point &tSuffix,
                            uint32_t nbPrefix);

    // Carrega os pontos de partida (um por thread) e lanca o primeiro kernel
    bool SetKeys(Point *p);

    // Preload assincrono de pontos para o buffer inativo via streamCopy
    bool PreloadKeysAsync(Point *p);

    // Enfileira o proximo kernel no streamCompute sincronizado com streamCopy
    bool LaunchNextPipelined();

    // Ha um kernel proximo enfileirado no pipeline aguardando leitura?
    bool HasInFlight() const { return kernelInFlight; }

    // Quantos sub-blocos de sufixo cada lancamento processa internamente
    // (geracao continua). 1 = classico. Deve ser chamado antes de SetKeys.
    bool SetBlocksPerLaunch(uint32_t n);

    // Coleta os resultados do kernel anterior e lanca o proximo
    bool Launch(std::vector<KA_ITEM> &found, bool spinWait = false);

    // Coleta os resultados do kernel em voo SEM relancar (modo aleatorio)
    bool LaunchRead(std::vector<KA_ITEM> &found);

    int GetNbThread();
    int GetGroupSize();

    // Quantos prefixos cada thread cobre por chamada de kernel
    // (= nbGroup * GRP_SIZE, ou seja NP arredondado para cima)
    uint32_t GetPrefixPerCall();

    std::string deviceName;

    static void PrintCudaInfo();

private:

    bool callKernel();

    int      nbThread;
    int      nbThreadPerGroup;
    uint64_t *inputKey[2];
    uint64_t *inputKeyPinned[2];
    uint32_t *outputBuf[2];
    uint32_t *outputBufPinned[2];

    cudaStream_t streamCompute;
    cudaStream_t streamCopy;

    cudaEvent_t evtCopyDone[2];
    cudaEvent_t evtKernelDone[2];

    int      activeBuf;
    bool     hasPipelinedNext;
    bool     kernelInFlight;

    bool     initialised;
    uint32_t maxFound;
    uint32_t outputSize;
    bool     lostWarning;

    uint32_t nbPrefix;       // NP
    uint32_t nbGroup;        // ceil(NP / GRP_SIZE)
};

#endif // GPUENGINE_KEYALL_H
