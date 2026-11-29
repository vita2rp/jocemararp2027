/*
 * KeyAll - Busca por Hash160 exato usando PRODUTO CARTESIANO prefixo x sufixo
 * KeyAll.h
 *
 * chave = prefixo * D + sufixo,  D = 16^(digitos hex do sufixo)
 *
 * Exemplo (range 30 bits):
 *   prefixos 3000..3fff  (4096)
 *   sufixos  0000..ffff  (65536)
 *   chave    3d94cd64 = 0x3d94 * 0x10000 + 0xcd64
 */

#ifndef KEYALL_H
#define KEYALL_H

#include <string>
#include <vector>
#include <atomic>
#include <stdint.h>
#include <mutex>
#include <condition_variable>
#include <thread>

#if defined(__has_include)
  #if __has_include("SECP256k1.h")
    #include "SECP256k1.h"
  #elif __has_include("../SECP256k1.h")
    #include "../SECP256k1.h"
  #else
    #include "SECP256k1.h"
  #endif
#else
  #include "SECP256k1.h"
#endif

#if defined(__has_include)
  #if __has_include("KeyAll/GPU/GPUEngine_KeyAll.h")
    #include "KeyAll/GPU/GPUEngine_KeyAll.h"
  #elif __has_include("GPU/GPUEngine_KeyAll.h")
    #include "GPU/GPUEngine_KeyAll.h"
  #else
    #include "KeyAll/GPU/GPUEngine_KeyAll.h"
  #endif
#else
  #include "KeyAll/GPU/GPUEngine_KeyAll.h"
#endif

#ifdef WIN64
  #include <Windows.h>
#else
  #include <pthread.h>
#endif

// Nome default do arquivo de checkpoint
#define KA_CKPT_DEFAULT   "keyall_checkpoint.json"
#define KA_CKPT_VERSION   1
#define KA_CKPT_INTERVAL  30      // segundos entre gravacoes automaticas
#define KA_MAX_GPU        256

// Setado pelo handler de SIGINT/SIGTERM: para a busca de forma limpa para
// que o checkpoint final seja gravado antes de sair.
extern std::atomic<bool> g_kaInterrupt;

// Ordem de varredura dos sufixos
enum KA_SCAN_MODE {
    KA_SCAN_SEQUENTIAL = 0,   // 0, 1, 2, ... (default)
    KA_SCAN_RANDOM     = 1    // blocos embaralhados sem repeticao (PRP)
};

class KeyAll;

typedef struct {
    KeyAll  *obj;
    int      threadId;
    bool     isRunning;
    bool     hasStarted;
    bool     finished;    // thread terminou (com ou sem sucesso na inicializacao)
    int      gridSizeX;
    int      gridSizeY;
    int      gpuId;
} KA_TH_PARAM;

// Estado de progresso publicado por cada thread GPU para o checkpoint
typedef struct {
    Int      curSuffix;    // sufixo atual da thread 0 desta GPU
    uint64_t keysDone;     // chaves ja verificadas por esta GPU
    int      nbThread;     // threads GPU desta placa (para validar retomada)
    bool     valid;
} KA_CKPT_STATE;

// -----------------------------------------------------------------------------------------

class KeyAll {

public:

    // hash160Target : 20 bytes do Hash160 procurado
    // prefixStartHex: primeiro prefixo em hex   (ex: "3000")
    // prefixEndHex  : ultimo prefixo em hex     (ex: "3fff")
    // suffixHexLen  : quantidade de digitos hex do sufixo (ex: 4 -> 0000..ffff)
    // outputFile    : arquivo de saida (vazio = so stdout)
    // ckptFile      : arquivo JSON de checkpoint ("" = desabilitado)
    // ckptResume    : true = retomar de onde o checkpoint parou
    // ckptInterval  : segundos entre gravacoes automaticas
    KeyAll(Secp256K1    *secp,
           const uint8_t hash160Target[20],
           const std::string &prefixStartHex,
           const std::string &prefixEndHex,
           int                suffixHexLen,
           const std::string &outputFile,
           uint32_t           maxFound     = 65536,
           const std::string &ckptFile     = KA_CKPT_DEFAULT,
           bool               ckptResume   = false,
           int                ckptInterval = KA_CKPT_INTERVAL,
           KA_SCAN_MODE       scanMode     = KA_SCAN_SEQUENTIAL,
           uint64_t           randomSeed   = 0,       // 0 = sortear
           // Janela de sufixos [suffixStart, suffixEnd]. Vazio = 0 .. D-1.
           const std::string &suffixStartHex = "",
           const std::string &suffixEndHex   = "");

    ~KeyAll();

    void Search(std::vector<int> &gpuIds, std::vector<int> &gridSize);

    void FindKeyGPU(KA_TH_PARAM *p);

    // Nome default do checkpoint DERIVADO da busca: alvo + intervalo de
    // prefixos + tamanho do sufixo. Cada range tem o seu proprio arquivo, logo
    // trocar de range nunca sobrescreve o progresso de outro (e comeca do zero).
    static std::string CheckpointName(const std::string &hash160Hex,
                                      const std::string &prefixStartHex,
                                      const std::string &prefixEndHex,
                                      int                suffixHexLen,
                                      KA_SCAN_MODE       scanMode = KA_SCAN_SEQUENTIAL,
                                      const std::string &suffixStartHex = "",
                                      const std::string &suffixEndHex   = "");

    // Lista os checkpoints do KeyAll encontrados em um diretorio
    static void ListCheckpoints(const std::string &dir);

    // Consulta se o arquivo de checkpoint (ou seu .tmp) existe no disco
    static bool CheckpointFileExists(const std::string &path);

    // Getters para inspecao de checkpoint
    int         getSavedThreadCount() const { return ckptThreadCount; }
    int         getSavedNbGpu() const       { return ckptNbGpu; }
    bool        isCkptLoaded() const        { return ckptLoaded; }
    uint64_t    getResumeKeysTotal() const  { return resumeKeysTotal; }
    const std::string& getCkptFile() const  { return ckptFile; }

private:

    // Gera a tabela de multiplos do passo D:
    //   table[i] = (i+1) * D * G   (i = 0 .. KA_TABLE_SIZE-1)
    //   tGroup   = GRP_SIZE * D * G
    void buildStepTable(int groupSize, Point *table, Point &tGroup);

    // Pontos de partida: thread t recebe o sufixo (suffixBase + t)
    // keys[t]  = prefixStart * D + sufixo
    // p[t]     = (keys[t] + (groupSize/2) * D) * G     <- centro do 1o grupo
    void getGPUStartingKeys(const Int &suffixBase,
                            int   nbThread,
                            int   groupSize,
                            Int  *keys,
                            Point *p);

    // Reconstroi a chave, confirma o hash na CPU e salva.
    //   chave = baseKey + subBlock * suffixStride + prefixOff * D
    // subBlock/suffixStride cobrem a geracao continua (blocksPerLaunch > 1).
    // Com blocksPerLaunch == 1, subBlock e sempre 0 e o termo desaparece.
    bool checkAndSaveKey(Int &baseKey, uint32_t prefixOff, bool mode,
                         uint32_t subBlock = 0, uint64_t suffixStride = 0);

    void outputResult(const std::string &privHex,
                      const std::string &pubHex,
                      const std::string &address,
                      const std::string &prefixHex,
                      const std::string &suffixHex);

    bool isAlive(KA_TH_PARAM *params, int n);

    void printStatus(double elapsed, uint64_t sessionKeys,
                     const std::string &suffixHex);

    // ---- checkpoint ----

    // Cada thread GPU publica, ao fim de cada wave, o sufixo que ainda NAO foi
    // verificado (ponto exato de retomada) e quantas chaves ja conferiu.
    void publishCkptState(int threadId, const Int &curSuffix,
                          uint64_t keysDone, int nbThread);

    // Gravacao atomica (.tmp + rename) do estado atual
    bool saveCheckpoint(bool isFinal);

    // Le o arquivo e valida contra os parametros da busca atual.
    // Retorna false se o checkpoint for incompativel (busca deve abortar).
    bool loadCheckpoint(bool &fileExists);

    // Ponto de partida do sufixo desta GPU (aplica o checkpoint se houver)
    void resolveStartSuffix(int threadId, int nbThread, Int &suffixBase);

    // ---- modo aleatorio (blocos embaralhados sem repeticao) ----
    // O espaco de sufixos e dividido em BLOCOS de (blocksPerLaunch * stride)
    // sufixos consecutivos, onde stride = nbThread * nbGPU. A busca visita os
    // blocos em ordem pseudoaleatoria (PRP), sem repetir e cobrindo todos.
    //
    // A velocidade vem do PIPELINE no host: enquanto a GPU processa o bloco N,
    // a CPU calcula os pontos de partida do bloco N+1 em outro buffer. Assim a
    // GPU nunca fica esperando a preparacao (era o que derrubava a taxa).
    //
    // nbBlocks      : quantidade total de blocos
    // prpPermute    : indice 'i' (0..nbBlocks-1) -> bloco embaralhado
    // suffixOfBlock : sufixo inicial do bloco (idx * blocksPerLaunch * stride)
    void     computeBlockLayout(uint64_t stride);
    uint64_t prpPermute(uint64_t index) const;   // Feistel bijetora
    void     suffixOfBlock(uint64_t blockIdx, uint64_t stride, Int &out) const;

    // Converte um OFFSET (0..nbSuffix-1, base interna) no sufixo ABSOLUTO
    // (suffixStart + offset). Usado para o display e para gravar positions[]
    // no checkpoint com o valor real da janela, nao o offset relativo.
    void     absoluteSuffix(const Int &offset, Int &out) const;

    // ---- dados compartilhados ----
    Secp256K1  *secp;
    uint8_t     targetHash[20];
    std::string outputFile;
    uint32_t    maxFound;

    // ---- parametros do produto cartesiano ----
    std::string prefixStartHex;   // texto original (para o checkpoint)
    std::string prefixEndHex;
    Int      prefixStart;    // primeiro prefixo
    Int      prefixEnd;      // ultimo prefixo
    uint32_t nbPrefix;       // NP = prefixEnd - prefixStart + 1
    int      suffixHexLen;   // digitos hex do sufixo
    Int      stepD;          // D = 16^suffixHexLen

    // Janela de sufixos efetivamente varrida: [suffixStart, suffixStart+nbSuffix-1].
    // Sem --suffix-start/--suffix-end: suffixStart = 0 e nbSuffix = D (tudo).
    // Internamente a busca trabalha com OFFSETS 0..nbSuffix-1 e soma suffixStart
    // ao montar a chave, entao todo o resto do codigo (blocos, PRP, checkpoint)
    // continua identico.
    Int      suffixStart;    // primeiro sufixo da janela
    Int      suffixEndInc;   // ultimo sufixo da janela (inclusive) - so p/ display
    std::string suffixStartHex;  // texto original (para o checkpoint)
    std::string suffixEndHex;
    bool     suffixWindowed; // true se a janela foi restringida via CLI

    Int      nbSuffix;       // NS = tamanho da janela (D se nao restringida)
    Int      totalSpace;     // NP * NS

    std::atomic<bool> found;
    uint64_t counters[KA_MAX_GPU];
    double   startTime;
    int      nbGPUTotal;     // quantas GPUs dividem o espaco de sufixos

    // ---- modo de varredura ----
    KA_SCAN_MODE scanMode;
    uint64_t     randomSeed;    // semente do PRP (fixa a permutacao)
    uint64_t     nbBlocks;      // total de SUPER-blocos
    int          prpBits;       // bits do dominio do PRP (>= log2(nbBlocks))
    uint64_t     prpMask;       // (1<<prpBits)-1
    uint32_t     blocksPerLaunch; // sub-blocos processados por lancamento (geracao continua)
    // Contador de "quantos blocos ja foram sorteados" por GPU (para o random).
    // No sequencial nao e usado.
    uint64_t     wavePos[KA_MAX_GPU];
    uint64_t     resumeWavePos[KA_MAX_GPU];   // retomada do random

    // sufixo atual (para exibicao), protegido de forma relaxada
    std::atomic<uint64_t> curSuffixLow;

    // ---- estado do checkpoint ----
    std::string   ckptFile;
    bool          ckptResume;
    int           ckptInterval;
    KA_CKPT_STATE ckptState[KA_MAX_GPU];   // publicado pelas threads GPU

    bool     ckptLoaded;         // checkpoint valido carregado
    int      ckptNbGpu;          // nb_gpu salvo
    int      ckptThreadCount;    // thread_count salvo (threads por GPU)
    Int      resumeSuffix[KA_MAX_GPU];
    Int      resumeMinSuffix;    // menor sufixo pendente entre as GPUs
    uint64_t resumeKeysGpu[KA_MAX_GPU];  // chaves acumuladas por GPU
    uint64_t resumeKeysTotal;    // chaves ja verificadas em sessoes anteriores
    double   resumeElapsed;      // tempo acumulado em sessoes anteriores
    bool     ckptWarned;         // aviso de relayout emitido uma unica vez

    // ---- thread de checkpoint em background ----
    // A gravacao (fwrite + fsync + rename) ocorre numa thread dedicada para
    // nunca bloquear o loop principal de exibicao/medicao de velocidade.
    // O loop principal faz apenas: ckptPending = true; ckptCv.notify_one().
    // Latencia adicionada ao loop principal: ~1 us (mutex + notify).
    std::thread              ckptThread;
    std::mutex               ckptBgMutex;    // protege ckptPending / ckptBgStop
    std::condition_variable  ckptCv;
    bool                     ckptPending;    // true = ha save a fazer
    bool                     ckptFinal;      // true = save final (isFinal=true)
    bool                     ckptBgStop;     // true = thread deve sair

#ifdef WIN64
    HANDLE ghMutex;
#else
    pthread_mutex_t ghMutex;
#endif
};

#endif // KEYALL_H
