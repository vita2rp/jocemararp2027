/*
 * KeyAll - Busca por Hash160 exato usando PRODUTO CARTESIANO prefixo x sufixo
 * KeyAll.cpp
 *
 * chave = prefixo * D + sufixo    (D = 16^suffixHexLen)
 *
 * Cada thread da GPU pega UM sufixo e cruza contra TODOS os prefixos.
 */

#if defined(__has_include)
  #if __has_include("KeyAll/KeyAll.h")
    #include "KeyAll/KeyAll.h"
  #elif __has_include("KeyAll.h")
    #include "KeyAll.h"
  #else
    #include "KeyAll/KeyAll.h"
  #endif
#else
  #include "KeyAll/KeyAll.h"
#endif
#include "Timer.h"
#include "Int.h"
#include "Point.h"
#include "Base58.h"
#include "hash/sha256.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <inttypes.h>
#include <time.h>
#include <signal.h>
#include <algorithm>

#ifdef WIN64
  #include <Windows.h>
  #include <io.h>       // _commit (fsync do arquivo no Windows)
#else
  #include <pthread.h>
  #include <unistd.h>
  #include <dirent.h>
  #include <fcntl.h>    // open/O_* para fsync do diretorio
  #include <sys/stat.h>
#endif

// -----------------------------------------------------------------------------------------
// Interrupcao limpa (Ctrl+C): as threads saem do laco e o checkpoint final e gravado.
// -----------------------------------------------------------------------------------------
std::atomic<bool> g_kaInterrupt(false);

static void kaSignalHandler(int) {
    g_kaInterrupt.store(true);
}

// Cores ANSI para destacar o resultado
#define KA_RED    "\033[1;31m"
#define KA_GREEN  "\033[1;32m"
#define KA_RESET  "\033[0m"

#ifdef WIN64
static inline void setConsoleGreen() {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    if (h != INVALID_HANDLE_VALUE) {
        SetConsoleTextAttribute(h, FOREGROUND_GREEN | FOREGROUND_INTENSITY);
    }
}
static inline void resetConsoleColor() {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    if (h != INVALID_HANDLE_VALUE) {
        SetConsoleTextAttribute(h, FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE);
    }
}
#else
static inline void setConsoleGreen() {}
static inline void resetConsoleColor() {}
#endif

// Arquivo fixo de auto-save (alem do -o opcional)
#define KA_AUTOSAVE_FILE "chave_privada_encontrada.txt"

// -----------------------------------------------------------------------------------------
// Helper: hex com zeros a esquerda ate 'width' digitos
// -----------------------------------------------------------------------------------------
static std::string padHex(const std::string &hex, int width) {
    std::string s = hex;
    // normaliza para minusculas
    for (char &c : s) if (c >= 'A' && c <= 'F') c = (char)(c - 'A' + 'a');
    if ((int)s.size() >= width) return s;
    return std::string(width - s.size(), '0') + s;
}

// -----------------------------------------------------------------------------------------
// Endereco P2PKH (base58check) a partir do Hash160.
//
// Implementado aqui de proposito: o sha256_checksum() de hash/sha256.cpp do
// VanitySearch retorna um checksum incorreto (verificado contra sha256sum),
// o que produzia enderecos com os ultimos caracteres errados. Aqui usamos
// sha256() duas vezes, que confere com a referencia.
// -----------------------------------------------------------------------------------------
static std::string makeP2PKHAddress(const uint8_t *hash160) {
    unsigned char payload[25];
    payload[0] = 0x00;                       // version byte mainnet P2PKH
    memcpy(payload + 1, hash160, 20);

    uint8_t d1[32], d2[32];
    sha256(payload, 21, d1);
    sha256(d1, 32, d2);
    memcpy(payload + 21, d2, 4);             // checksum = primeiros 4 bytes

    return EncodeBase58(payload, payload + 25);
}

// =========================================================================================
//  CHECKPOINT - helpers
//
//  Formato copiado do checkpoint de referencia (scan_checkpoint.json):
//  JSON plano, gravacao atomica (.tmp + rename), "positions" com o estado de
//  cada worker em hex de 256 bits.
//
//  Diferenca: no KeyAll uma "position" e o SUFIXO pendente de cada GPU. Todas
//  as threads da placa derivam de um unico numero (keys[i] = keys[0] + i),
//  logo nao ha necessidade de gravar 34816 posicoes por placa.
// =========================================================================================

// Int -> hex de 64 digitos (256 bits), minusculo, com zeros a esquerda
static std::string intToHex256(const Int &v) {
    char buf[80];
    snprintf(buf, sizeof(buf),
             "%016" PRIx64 "%016" PRIx64 "%016" PRIx64 "%016" PRIx64,
             (uint64_t)v.bits64[3], (uint64_t)v.bits64[2],
             (uint64_t)v.bits64[1], (uint64_t)v.bits64[0]);
    return std::string(buf);
}

// Numero com separador de milhar (estilo "1,048,576" do buscador de referencia)
static std::string groupDigits(uint64_t v) {
    char raw[32];
    snprintf(raw, sizeof(raw), "%" PRIu64, v);
    std::string in(raw), out;
    int n = (int)in.size();
    for (int i = 0; i < n; i++) {
        if (i > 0 && ((n - i) % 3) == 0) out.push_back(',');
        out.push_back(in[i]);
    }
    return out;
}

// Posiciona no primeiro caractere do valor da chave "key"
static bool jsonFindValue(const std::string &js, const char *key, size_t &vpos) {
    std::string pat = std::string("\"") + key + "\"";
    size_t p = js.find(pat);
    if (p == std::string::npos) return false;
    p = js.find(':', p + pat.size());
    if (p == std::string::npos) return false;
    p++;
    while (p < js.size() && (js[p]==' '||js[p]=='\t'||js[p]=='\n'||js[p]=='\r')) p++;
    if (p >= js.size()) return false;
    vpos = p;
    return true;
}

static bool jsonGetString(const std::string &js, const char *key, std::string &out) {
    size_t p;
    if (!jsonFindValue(js, key, p)) return false;
    if (js[p] != '"') return false;
    size_t e = js.find('"', p + 1);
    if (e == std::string::npos) return false;
    out = js.substr(p + 1, e - p - 1);
    return true;
}

static bool jsonGetU64(const std::string &js, const char *key, uint64_t &out) {
    size_t p;
    if (!jsonFindValue(js, key, p)) return false;
    if (js[p] == '"') p++;                       // aceita numero em string
    if (p >= js.size() || js[p] < '0' || js[p] > '9') return false;
    out = strtoull(js.c_str() + p, NULL, 10);
    return true;
}

static bool jsonGetDouble(const std::string &js, const char *key, double &out) {
    size_t p;
    if (!jsonFindValue(js, key, p)) return false;
    if (js[p] == '"') p++;
    out = strtod(js.c_str() + p, NULL);
    return true;
}

static bool jsonGetStringArray(const std::string &js, const char *key,
                               std::vector<std::string> &out)
{
    size_t p;
    out.clear();
    if (!jsonFindValue(js, key, p)) return false;
    if (js[p] != '[') return false;
    size_t end = js.find(']', p);
    if (end == std::string::npos) return false;

    size_t q = p + 1;
    while (q < end) {
        size_t a = js.find('"', q);
        if (a == std::string::npos || a > end) break;
        size_t b = js.find('"', a + 1);
        if (b == std::string::npos || b > end) break;
        out.push_back(js.substr(a + 1, b - a - 1));
        q = b + 1;
    }
    return true;
}

static bool jsonGetU64Array(const std::string &js, const char *key,
                            std::vector<uint64_t> &out)
{
    size_t p;
    out.clear();
    if (!jsonFindValue(js, key, p)) return false;
    if (js[p] != '[') return false;
    size_t end = js.find(']', p);
    if (end == std::string::npos) return false;

    size_t q = p + 1;
    while (q < end) {
        while (q < end && (js[q] < '0' || js[q] > '9')) q++;
        if (q >= end) break;
        out.push_back(strtoull(js.c_str() + q, NULL, 10));
        while (q < end && js[q] >= '0' && js[q] <= '9') q++;
    }
    return true;
}

// -----------------------------------------------------------------------------------------
// Wrapper C para pthread / CreateThread
// -----------------------------------------------------------------------------------------
#ifdef WIN64
static DWORD WINAPI _threadGPU(LPVOID lpParam) {
    KA_TH_PARAM *p = (KA_TH_PARAM *)lpParam;
    p->obj->FindKeyGPU(p);
    return 0;
}
#else
static void *_threadGPU(void *lpParam) {
    KA_TH_PARAM *p = (KA_TH_PARAM *)lpParam;
    p->obj->FindKeyGPU(p);
    return nullptr;
}
#endif

// -----------------------------------------------------------------------------------------
// Construtor
// -----------------------------------------------------------------------------------------
KeyAll::KeyAll(Secp256K1    *secp,
               const uint8_t hash160Target[20],
               const std::string &prefixStartHex,
               const std::string &prefixEndHex,
               int                suffixHexLen,
               const std::string &outputFile,
               uint32_t           maxFound,
               const std::string &ckptFile,
               bool               ckptResume,
               int                ckptInterval,
               KA_SCAN_MODE       scanMode,
               uint64_t           randomSeed,
               const std::string &suffixStartHex,
               const std::string &suffixEndHex)
    : secp(secp), outputFile(outputFile), maxFound(maxFound),
      prefixStartHex(prefixStartHex), prefixEndHex(prefixEndHex),
      suffixHexLen(suffixHexLen),
      suffixStartHex(suffixStartHex), suffixEndHex(suffixEndHex),
      suffixWindowed(false),
      found(false), nbGPUTotal(1),
      scanMode(scanMode), randomSeed(randomSeed),
      nbBlocks(0), prpBits(0), prpMask(0), blocksPerLaunch(1),
      curSuffixLow(0),
      ckptFile(ckptFile), ckptResume(ckptResume), ckptInterval(ckptInterval),
      ckptLoaded(false), ckptNbGpu(0), ckptThreadCount(0),
      resumeKeysTotal(0), resumeElapsed(0.0), ckptWarned(false)
{
    memcpy(targetHash, hash160Target, 20);
    memset(counters, 0, sizeof(counters));

    for (int i = 0; i < KA_MAX_GPU; i++) {
        ckptState[i].keysDone = 0;
        ckptState[i].nbThread = 0;
        ckptState[i].valid    = false;
        ckptState[i].curSuffix.SetInt32(0);
        resumeSuffix[i].SetInt32(0);
        resumeKeysGpu[i] = 0;
        wavePos[i]       = 0;
        resumeWavePos[i] = 0;
    }
    resumeMinSuffix.SetInt32(0);

    if (ckptInterval < 1) this->ckptInterval = 1;

    // Campos da thread de checkpoint em background (inicializados aqui;
    // a thread em si so e criada em Search() para ter acesso ao contexto
    // completo da busca).
    ckptPending = false;
    ckptFinal   = false;
    ckptBgStop  = false;

    // Semente do PRP: se 0, sorteia uma. Fixa a permutacao para retomada.
    if (scanMode == KA_SCAN_RANDOM && randomSeed == 0) {
        this->randomSeed =
            ((uint64_t)time(NULL) << 20) ^ (uint64_t)clock() ^ 0x9E3779B97F4A7C15ULL;
        if (this->randomSeed == 0) this->randomSeed = 0xD1B54A32D192ED03ULL;
    }

    prefixStart.SetBase16((char *)prefixStartHex.c_str());
    prefixEnd.SetBase16((char *)prefixEndHex.c_str());

    // NP = prefixEnd - prefixStart + 1
    Int np(&prefixEnd);
    np.Sub(&prefixStart);
    np.AddOne();
    nbPrefix = (uint32_t)np.bits64[0];

    // D = 16^suffixHexLen = 2^(4*suffixHexLen)
    stepD.SetInt32(1);
    stepD.ShiftL((uint32_t)(4 * suffixHexLen));

    // ---- Janela de sufixos [suffixStart, suffixEndInc] ----
    // Sem restricao: 0 .. D-1  (nbSuffix = D). Com --suffix-start/--suffix-end:
    // varre apenas essa faixa. Internamente usamos OFFSETS 0..nbSuffix-1 e
    // somamos suffixStart ao montar a chave (getGPUStartingKeys / checkAndSaveKey).
    if (!suffixStartHex.empty() || !suffixEndHex.empty()) {
        suffixWindowed = true;

        if (!suffixStartHex.empty())
            suffixStart.SetBase16((char *)suffixStartHex.c_str());
        else
            suffixStart.SetInt32(0);

        if (!suffixEndHex.empty()) {
            suffixEndInc.SetBase16((char *)suffixEndHex.c_str());
        } else {
            // fim = D-1
            suffixEndInc.Set(&stepD);
            suffixEndInc.SubOne();
        }

        // nbSuffix = suffixEndInc - suffixStart + 1
        nbSuffix.Set(&suffixEndInc);
        nbSuffix.Sub(&suffixStart);
        nbSuffix.AddOne();
    } else {
        suffixStart.SetInt32(0);
        // suffixEndInc = D - 1
        suffixEndInc.Set(&stepD);
        suffixEndInc.SubOne();
        // NS = D  (sufixos de 0 .. D-1)
        nbSuffix.Set(&stepD);
    }

    // totalSpace = NP * NS
    totalSpace.Set(&nbSuffix);
    totalSpace.Mult((uint64_t)nbPrefix);

#ifdef WIN64
    ghMutex = CreateMutex(NULL, FALSE, NULL);
#else
    pthread_mutex_init(&ghMutex, NULL);
#endif
}

// -----------------------------------------------------------------------------------------
KeyAll::~KeyAll() {
#ifdef WIN64
    CloseHandle(ghMutex);
#else
    pthread_mutex_destroy(&ghMutex);
#endif
}

// -----------------------------------------------------------------------------------------
// buildStepTable
// Gera a tabela usada pelo kernel para andar de prefixo em prefixo:
//   table[i] = (i+1) * D * G     i = 0 .. KA_TABLE_SIZE-1   (512 pontos)
//   tGroup   = GRP_SIZE * D * G
//
// Construida incrementalmente (Q, 2Q, 3Q, ...) com uma soma de pontos por
// entrada, em vez de 512 multiplicacoes escalares.
// -----------------------------------------------------------------------------------------
void KeyAll::buildStepTable(int groupSize, Point *table, Point &tGroup) {

    // Q = D * G
    Point Q = secp->ComputePublicKey(&stepD);

    // table[0] = Q
    // table[1] = 2Q  -> precisa de DUPLICACAO: AddDirect(Q,Q) divide por zero
    // table[i] = table[i-1] + Q   (i >= 2, pontos distintos: seguro)
    table[0] = Q;
    if (KA_TABLE_SIZE > 1)
        table[1] = secp->DoubleDirect(Q);
    for (int i = 2; i < KA_TABLE_SIZE; i++)
        table[i] = secp->AddDirect(table[i - 1], Q);

    // tGroup = (GRP_SIZE * D) * G
    Int kGroup(&stepD);
    kGroup.Mult((uint64_t)groupSize);
    tGroup = secp->ComputePublicKey(&kGroup);
}

// -----------------------------------------------------------------------------------------
// getGPUStartingKeys
// thread t recebe o sufixo (suffixBase + t):
//   keys[t] = prefixStart * D + (suffixBase + t)        <- prefixo offset 0
//   p[t]    = (keys[t] + (groupSize/2) * D) * G         <- centro do 1o grupo
//
// Como keys[t+1] - keys[t] == 1, os pontos sao encadeados com uma soma de
// pontos por thread (p[t+1] = p[t] + G) em vez de uma multiplicacao escalar.
// -----------------------------------------------------------------------------------------
void KeyAll::getGPUStartingKeys(const Int &suffixBase,
                                int   nbThread,
                                int   groupSize,
                                Int  *keys,
                                Point *p)
{
    // base = prefixStart * D + suffixStart
    // (suffixBase e sempre um OFFSET 0..nbSuffix-1 dentro da janela; a origem
    //  real da janela e suffixStart, somada aqui uma unica vez)
    Int base(&prefixStart);
    base.Mult(&stepD);
    base.Add(&suffixStart);

    // keys[0] = base + suffixBase(offset)
    keys[0].Set(&base);
    keys[0].Add((Int *)&suffixBase);

    for (int i = 1; i < nbThread; i++) {
        keys[i].Set(&keys[i - 1]);
        keys[i].AddOne();
    }

    // deslocamento do centro = (groupSize/2) * D
    Int halfGroupD(&stepD);
    halfGroupD.Mult((uint64_t)(groupSize / 2));

    // p[0] por multiplicacao escalar; os demais por soma de G
    Int c0(&keys[0]);
    c0.Add(&halfGroupD);
    p[0] = secp->ComputePublicKey(&c0);

    for (int i = 1; i < nbThread; i++) {
        // Guarda o caso degenerado p[i-1] == G (chord formula dividiria por zero)
        if (p[i - 1].x.IsEqual(&secp->G.x))
            p[i] = secp->DoubleDirect(p[i - 1]);
        else
            p[i] = secp->AddDirect(p[i - 1], secp->G);
    }
}

// -----------------------------------------------------------------------------------------
// checkAndSaveKey
// chave = baseKey + subBlock * suffixStride + prefixOff * D
// Recalcula o Hash160 na CPU antes de aceitar (nunca ha falso positivo).
// -----------------------------------------------------------------------------------------
bool KeyAll::checkAndSaveKey(Int &baseKey, uint32_t prefixOff, bool mode,
                             uint32_t subBlock, uint64_t suffixStride) {

    // offset = prefixOff * D
    Int offset(&stepD);
    offset.Mult((uint64_t)prefixOff);

    Int k(&baseKey);
    k.Add(&offset);

    // Geracao continua: o kernel avancou 'subBlock' sufixos internamente
    if (subBlock != 0 && suffixStride != 0)
        k.Add((uint64_t)subBlock * suffixStride);

    if (k.IsZero() || !k.IsLower(&secp->order))
        return false;

    // ---- Guarda de LIMITES do espaco de busca ----
    // A geracao continua (blocksPerLaunch) e o padding do ultimo grupo podem
    // fazer o kernel calcular chaves ALEM do que o usuario pediu. Aqui, na CPU,
    // recusamos qualquer chave cujo sufixo caia fora da janela pedida ou cujo
    // prefixo passe do fim. Sem isso, uma faixa --suffix-start/--suffix-end
    // poderia "achar" um sufixo de outra faixa (bug de vazamento de janela).
    {
        Int pfxChk(&k);
        Int sfxChk;
        pfxChk.Div(&stepD, &sfxChk);          // sfxChk = k mod D, pfxChk = k div D

        // sufixo dentro de [suffixStart, suffixStart + nbSuffix - 1]
        if (sfxChk.IsLower(&suffixStart)) return false;
        Int rel(&sfxChk);
        rel.Sub(&suffixStart);                // rel = sufixo - suffixStart
        if (!rel.IsLower(&nbSuffix)) return false;

        // prefixo dentro de [prefixStart, prefixEnd]
        if (pfxChk.IsLower(&prefixStart)) return false;
        if (pfxChk.IsGreater(&prefixEnd))  return false;
    }

    Point pubKey = secp->ComputePublicKey(&k);
    uint8_t h[20];
    secp->GetHash160(P2PKH, mode, pubKey, h);

    if (memcmp(h, targetHash, 20) != 0) {
        // Nao confirmou: descarta (falso positivo da comparacao parcial)
        return false;
    }

    // ---- Decompoe a chave em prefixo || sufixo para exibicao ----
    // Derivado da CHAVE FINAL k (nao de baseKey): assim vale para qualquer
    // subBlock e nao depende de como o kernel chegou nesse ponto.
    //   sufixo  = k mod D
    //   prefixo = k div D
    Int pfx(&k);
    Int sfx;
    pfx.Div(&stepD, &sfx);

    std::string pubHex  = secp->GetPublicKeyHex(mode, pubKey);
    std::string addr    = makeP2PKHAddress(h);

    outputResult(k.GetBase16(), pubHex, addr,
                 pfx.GetBase16(), padHex(sfx.GetBase16(), suffixHexLen));
    return true;
}

// -----------------------------------------------------------------------------------------
// outputResult: destaque em vermelho + auto-save
// -----------------------------------------------------------------------------------------
void KeyAll::outputResult(const std::string &privHex,
                          const std::string &pubHex,
                          const std::string &address,
                          const std::string &prefixHex,
                          const std::string &suffixHex)
{
#ifdef WIN64
    WaitForSingleObject(ghMutex, INFINITE);
#else
    pthread_mutex_lock(&ghMutex);
#endif

    printf("\n\n");
    printf(KA_RED "=====================================================" KA_RESET "\n");
    printf(KA_RED "[+] SUCESSO ABSOLUTO! CHAVE ENCONTRADA!"              KA_RESET "\n");
    printf(KA_RED "====================================================="  KA_RESET "\n");
    printf(KA_RED "[+] Prefixo Vencedor : %s" KA_RESET "\n", prefixHex.c_str());
    printf(KA_RED "[+] Sufixo  Vencedor : %s" KA_RESET "\n", suffixHex.c_str());
    printf(KA_RED "[+] Chave Privada HEX: %s" KA_RESET "\n", privHex.c_str());
    printf(KA_RED "[+] Chave Publica    : %s" KA_RESET "\n", pubHex.c_str());
    printf(KA_RED "[+] Endereco         : %s" KA_RESET "\n", address.c_str());
    printf(KA_RED "=====================================================" KA_RESET "\n\n");
    fflush(stdout);

    // ---- Auto-save fixo ----
    FILE *f = fopen(KA_AUTOSAVE_FILE, "a");
    if (f) {
        fprintf(f, "=====================================================\n");
        fprintf(f, "CHAVE ENCONTRADA\n");
        fprintf(f, "Prefixo      : %s\n", prefixHex.c_str());
        fprintf(f, "Sufixo       : %s\n", suffixHex.c_str());
        fprintf(f, "PrivKey(HEX) : %s\n", privHex.c_str());
        fprintf(f, "PubKey(HEX)  : %s\n", pubHex.c_str());
        fprintf(f, "Endereco     : %s\n", address.c_str());
        fprintf(f, "Hash160 alvo : ");
        for (int i = 0; i < 20; i++) fprintf(f, "%02x", targetHash[i]);
        fprintf(f, "\n=====================================================\n");
        fclose(f);
        printf(KA_GREEN "[*] Salvo em: %s" KA_RESET "\n\n", KA_AUTOSAVE_FILE);
    } else {
        printf("[!] Nao foi possivel escrever em %s\n\n", KA_AUTOSAVE_FILE);
    }

    // ---- Arquivo opcional -o ----
    if (!outputFile.empty()) {
        FILE *g = fopen(outputFile.c_str(), "a");
        if (g) {
            fprintf(g, "Prefixo: %s | Sufixo: %s\n", prefixHex.c_str(), suffixHex.c_str());
            fprintf(g, "PrivKey(HEX): %s\n", privHex.c_str());
            fprintf(g, "PubKey(HEX): %s\n",  pubHex.c_str());
            fprintf(g, "Address: %s\n",      address.c_str());
            fprintf(g, "---\n");
            fclose(g);
        }
    }

#ifdef WIN64
    ReleaseMutex(ghMutex);
#else
    pthread_mutex_unlock(&ghMutex);
#endif
}

// -----------------------------------------------------------------------------------------
bool KeyAll::isAlive(KA_TH_PARAM *params, int n) {
    for (int i = 0; i < n; i++)
        if (params[i].isRunning) return true;
    return false;
}

// -----------------------------------------------------------------------------------------
// printStatus
// -----------------------------------------------------------------------------------------
// A velocidade usa apenas as chaves DESTA sessao (senao um resume mostraria
// uma velocidade absurda no primeiro segundo). O percentual usa o total
// acumulado, incluindo o que ja tinha sido feito antes do checkpoint.
void KeyAll::printStatus(double elapsed, uint64_t sessionKeys,
                         const std::string &suffixHex)
{
    double speed = (elapsed > 0.0) ? (double)sessionKeys / elapsed : 0.0;

    // Denominador = espaco REALMENTE varrido (NP * tamanho da janela de
    // sufixos). Com --suffix-start/--suffix-end isso e menor que NP*16^len,
    // entao o percentual reflete o progresso dentro da janela pedida.
    double space = totalSpace.ToDouble();
    double total = (double)resumeKeysTotal + (double)sessionKeys;
    double pct   = (space > 0.0) ? (total / space) * 100.0 : 0.0;
    if (pct > 100.0) pct = 100.0;

    const char *unit = "Keys/s";
    double disp = speed;
    if (speed >= 1e9)      { disp = speed / 1e9; unit = "GKeys/s"; }
    else if (speed >= 1e6) { disp = speed / 1e6; unit = "MKeys/s"; }
    else if (speed >= 1e3) { disp = speed / 1e3; unit = "KKeys/s"; }

    printf("\r[%.1fs] Sufixo: %s | x%u prefixos | %.2f %s | %.4f%%   ",
           resumeElapsed + elapsed, suffixHex.c_str(), nbPrefix, disp, unit, pct);
    fflush(stdout);
}

// =========================================================================================
//  CHECKPOINT - implementacao
// =========================================================================================

// -----------------------------------------------------------------------------------------
// publishCkptState
// Chamado por cada thread GPU ao fim de uma wave. 'curSuffix' e o sufixo que
// AINDA NAO foi verificado -> e exatamente o ponto de retomada.
// -----------------------------------------------------------------------------------------
void KeyAll::publishCkptState(int threadId, const Int &curSuffix,
                              uint64_t keysDone, int nbThread)
{
    if (ckptFile.empty()) return;
    if (threadId < 0 || threadId >= KA_MAX_GPU) return;

#ifdef WIN64
    WaitForSingleObject(ghMutex, INFINITE);
#else
    pthread_mutex_lock(&ghMutex);
#endif

    ckptState[threadId].curSuffix.Set((Int *)&curSuffix);
    ckptState[threadId].keysDone = keysDone;
    ckptState[threadId].nbThread = nbThread;
    ckptState[threadId].valid    = true;

#ifdef WIN64
    ReleaseMutex(ghMutex);
#else
    pthread_mutex_unlock(&ghMutex);
#endif
}

// -----------------------------------------------------------------------------------------
// saveCheckpoint
// Grava .tmp e depois renomeia: o arquivo nunca fica pela metade se o processo
// morrer no meio da escrita (mesma tecnica do checkpoint de referencia).
// -----------------------------------------------------------------------------------------
bool KeyAll::saveCheckpoint(bool isFinal) {

    if (ckptFile.empty()) return false;

    // ---- snapshot sob mutex; a escrita em disco fica fora do lock ----
    Int      snapSuffix[KA_MAX_GPU];
    uint64_t snapKeys[KA_MAX_GPU];
    uint64_t snapWave[KA_MAX_GPU];
    int      snapThreads = 0;
    bool     allValid    = true;

#ifdef WIN64
    WaitForSingleObject(ghMutex, INFINITE);
#else
    pthread_mutex_lock(&ghMutex);
#endif
    for (int i = 0; i < nbGPUTotal && i < KA_MAX_GPU; i++) {
        if (!ckptState[i].valid) { allValid = false; break; }
        snapSuffix[i].Set(&ckptState[i].curSuffix);
        snapKeys[i]  = ckptState[i].keysDone;
        snapWave[i]  = wavePos[i];
        snapThreads  = ckptState[i].nbThread;
    }
#ifdef WIN64
    ReleaseMutex(ghMutex);
#else
    pthread_mutex_unlock(&ghMutex);
#endif

    // Enquanto alguma GPU nao publicou seu estado nao ha o que salvar sem
    // arriscar gravar posicoes desalinhadas.
    if (!allValid) return false;

    uint64_t sessionKeys = 0;
    for (int i = 0; i < nbGPUTotal && i < KA_MAX_GPU; i++)
        sessionKeys += snapKeys[i];

    uint64_t totalIter = resumeKeysTotal + sessionKeys;
    double   elapsed   = resumeElapsed + (Timer::get_tick() - startTime);

    // ---- timestamp ----
    char tsbuf[40], hourbuf[16];
    time_t nowt = time(NULL);
    struct tm tmv;
#ifdef WIN64
    localtime_s(&tmv, &nowt);
#else
    localtime_r(&nowt, &tmv);
#endif
    strftime(tsbuf,   sizeof(tsbuf),   "%Y-%m-%d %H:%M:%S", &tmv);
    strftime(hourbuf, sizeof(hourbuf), "%H:%M:%S",           &tmv);

    // ---- hash alvo em hex ----
    char thex[41];
    for (int i = 0; i < 20; i++) sprintf(thex + 2*i, "%02x", targetHash[i]);
    thex[40] = 0;

    // ---- monta o JSON ----
    std::string js;
    char line[512];

    js += "{\n";
    snprintf(line, sizeof(line), "  \"version\": %d,\n", KA_CKPT_VERSION);      js += line;
    snprintf(line, sizeof(line), "  \"timestamp\": \"%s\",\n", tsbuf);          js += line;
    js += "  \"engine\": \"gpu\",\n";
    js += "  \"source\": \"keyall\",\n";
    snprintf(line, sizeof(line), "  \"target\": \"%s\",\n", thex);              js += line;
    snprintf(line, sizeof(line), "  \"targets\": [\n    \"%s\"\n  ],\n", thex); js += line;
    js += "  \"mode\": \"cartesian\",\n";
    snprintf(line, sizeof(line), "  \"scan_mode\": \"%s\",\n",
             (scanMode == KA_SCAN_RANDOM) ? "random" : "sequential");           js += line;
    snprintf(line, sizeof(line), "  \"seed\": \"%016" PRIx64 "\",\n", randomSeed); js += line;
    snprintf(line, sizeof(line), "  \"nb_blocks\": %" PRIu64 ",\n", nbBlocks);   js += line;
    js += "  \"hash_mode\": \"both\",\n";

    // min / max: chave inicial e final do range completo (formato server.py)
    std::string sMin = prefixStartHex + padHex(suffixStart.GetBase16(), suffixHexLen);
    std::string sMax = prefixEndHex + padHex(suffixEndInc.GetBase16(), suffixHexLen);
    snprintf(line, sizeof(line), "  \"min\": \"%s\",\n", sMin.c_str()); js += line;
    snprintf(line, sizeof(line), "  \"max\": \"%s\",\n", sMax.c_str()); js += line;

    // prefixo (p1) e sufixo (p2), na mesma nomenclatura do checkpoint de referencia
    snprintf(line, sizeof(line), "  \"p1s\": \"%s\",\n", prefixStartHex.c_str()); js += line;
    snprintf(line, sizeof(line), "  \"p1e\": \"%s\",\n", prefixEndHex.c_str());   js += line;
    snprintf(line, sizeof(line), "  \"p1_len\": %d,\n", (int)prefixStartHex.size()); js += line;
    // p2s/p2e = INICIO e FIM reais da janela de sufixos varrida por esta maquina
    snprintf(line, sizeof(line), "  \"p2s\": \"%s\",\n",
             padHex(suffixStart.GetBase16(), suffixHexLen).c_str());              js += line;
    snprintf(line, sizeof(line), "  \"p2e\": \"%s\",\n",
             padHex(suffixEndInc.GetBase16(), suffixHexLen).c_str());             js += line;
    snprintf(line, sizeof(line), "  \"p2_len\": %d,\n", suffixHexLen);            js += line;
    snprintf(line, sizeof(line), "  \"p3s\": \"\",\n");                           js += line;
    snprintf(line, sizeof(line), "  \"p3e\": \"\",\n");                           js += line;
    snprintf(line, sizeof(line), "  \"p3_len\": 0,\n");                            js += line;
    snprintf(line, sizeof(line), "  \"suffix_len\": %d,\n", suffixHexLen);        js += line;
    snprintf(line, sizeof(line), "  \"suffix_windowed\": %s,\n",
             suffixWindowed ? "true" : "false");                                  js += line;
    snprintf(line, sizeof(line), "  \"nb_prefix\": %u,\n", nbPrefix);             js += line;
    snprintf(line, sizeof(line), "  \"total_space\": \"%s\",\n",
             totalSpace.GetBase10().c_str());                                     js += line;
    snprintf(line, sizeof(line), "  \"total_iter\": %" PRIu64 ",\n", totalIter);  js += line;
    snprintf(line, sizeof(line), "  \"elapsed\": %.3f,\n", elapsed);              js += line;
    snprintf(line, sizeof(line), "  \"final\": %s,\n", isFinal ? "true" : "false");js += line;
    snprintf(line, sizeof(line), "  \"nb_gpu\": %d,\n", nbGPUTotal);              js += line;
    snprintf(line, sizeof(line), "  \"thread_count\": %d,\n", snapThreads);       js += line;

    // positions[i] = sufixo pendente da GPU i (hex 256 bits)
    js += "  \"positions\": [\n";
    for (int i = 0; i < nbGPUTotal && i < KA_MAX_GPU; i++) {
        snprintf(line, sizeof(line), "    \"%s\"%s\n",
                 intToHex256(snapSuffix[i]).c_str(),
                 (i + 1 < nbGPUTotal) ? "," : "");
        js += line;
    }
    js += "  ],\n";

    js += "  \"keys_done\": [\n";
    for (int i = 0; i < nbGPUTotal && i < KA_MAX_GPU; i++) {
        snprintf(line, sizeof(line), "    %" PRIu64 "%s\n",
                 resumeKeysGpu[i] + snapKeys[i],
                 (i + 1 < nbGPUTotal) ? "," : "");
        js += line;
    }
    js += "  ],\n";

    // wave_pos[i] = quantos blocos a GPU i ja sorteou (modo aleatorio).
    // No sequencial fica tudo 0 e e ignorado na retomada.
    js += "  \"wave_pos\": [\n";
    for (int i = 0; i < nbGPUTotal && i < KA_MAX_GPU; i++) {
        snprintf(line, sizeof(line), "    %" PRIu64 "%s\n",
                 snapWave[i], (i + 1 < nbGPUTotal) ? "," : "");
        js += line;
    }
    js += "  ]\n";
    js += "}\n";

    // ---- escrita atomica E DURAVEL ----
    // A tecnica .tmp + rename garante que ninguem enxerga um arquivo pela
    // metade. Mas contra QUEDA DE ENERGIA isso nao basta: o rename (metadado)
    // pode ir para o disco antes do CONTEUDO do .tmp, que ainda esta no cache
    // do SO. Ao voltar a energia, o arquivo existe com o nome certo porem
    // vazio/lixo. Por isso forcamos fsync do arquivo ANTES do rename e, no
    // Linux, fsync do diretorio DEPOIS do rename.
    std::string tmp = ckptFile + ".tmp";
    FILE *f = fopen(tmp.c_str(), "wb");
    if (!f) {
        printf("\n[CHECKPOINT] Erro: nao foi possivel escrever em %s\n", tmp.c_str());
        return false;
    }
    if (fwrite(js.c_str(), 1, js.size(), f) != js.size()) {
        fclose(f);
        remove(tmp.c_str());
        printf("\n[CHECKPOINT] Erro de escrita em %s\n", tmp.c_str());
        return false;
    }

    // 1) empurra o buffer do stdio para o SO
    if (fflush(f) != 0) {
        fclose(f);
        remove(tmp.c_str());
        printf("\n[CHECKPOINT] Erro de flush em %s\n", tmp.c_str());
        return false;
    }

    // 2) forca o conteudo do arquivo para o DISCO FISICO (fsync)
#ifdef WIN64
    if (_commit(_fileno(f)) != 0) {
        fclose(f);
        remove(tmp.c_str());
        printf("\n[CHECKPOINT] Erro de sincronizacao (_commit) em %s\n", tmp.c_str());
        return false;
    }
#else
    if (fsync(fileno(f)) != 0) {
        fclose(f);
        remove(tmp.c_str());
        printf("\n[CHECKPOINT] Erro de sincronizacao (fsync) em %s\n", tmp.c_str());
        return false;
    }
#endif
    fclose(f);

    // 3) troca atomica do arquivo antigo pelo novo (ja garantido em disco)
#ifdef WIN64
    // MOVEFILE_WRITE_THROUGH: so retorna depois que a alteracao chega ao disco.
    if (!MoveFileExA(tmp.c_str(), ckptFile.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        printf("\n[CHECKPOINT] Erro ao renomear %s\n", tmp.c_str());
        return false;
    }
#else
    if (rename(tmp.c_str(), ckptFile.c_str()) != 0) {
        printf("\n[CHECKPOINT] Erro ao renomear %s\n", tmp.c_str());
        return false;
    }
    // 4) fsync do DIRETORIO: garante que a entrada renomeada tambem
    //    esteja persistida (senao o rename pode se perder na queda de energia).
    {
        std::string dir = ckptFile;
        size_t slash = dir.find_last_of('/');
        if (slash == std::string::npos) dir = ".";
        else dir = dir.substr(0, slash);
        int dfd = open(dir.c_str(), O_RDONLY
#ifdef O_DIRECTORY
                       | O_DIRECTORY
#endif
        );
        if (dfd >= 0) {
            fsync(dfd);
            close(dfd);
        }
    }
#endif

    setConsoleGreen();
    printf("\n\033[1;32m[CHECKPOINT] Salvo: %s | %s chaves | %s%s\033[0m\n",
           ckptFile.c_str(), groupDigits(totalIter).c_str(), hourbuf,
           isFinal ? "  (final)" : "");
    resetConsoleColor();
    fflush(stdout);
    return true;
}

// -----------------------------------------------------------------------------------------
// CheckpointFileExists
// Consulta se o arquivo de checkpoint (ou seu .tmp) existe no disco e contem dados.
// -----------------------------------------------------------------------------------------
bool KeyAll::CheckpointFileExists(const std::string &path) {
    if (path.empty()) return false;
    FILE *f = fopen(path.c_str(), "rb");
    if (f) {
        fseek(f, 0, SEEK_END);
        long sz = ftell(f);
        fclose(f);
        if (sz > 0) return true;
    }
    std::string tmp = path + ".tmp";
    f = fopen(tmp.c_str(), "rb");
    if (f) {
        fseek(f, 0, SEEK_END);
        long sz = ftell(f);
        fclose(f);
        if (sz > 0) return true;
    }
    return false;
}

// -----------------------------------------------------------------------------------------
// loadCheckpoint
// Valida o checkpoint contra os parametros da busca atual. Retornar false com
// fileExists = true significa "arquivo de outra busca": a execucao aborta para
// nao sobrescrever o progresso salvo.
// -----------------------------------------------------------------------------------------
// Le um arquivo inteiro para 'out'. Retorna false se nao existir ou vazio.
static bool readWholeFile(const std::string &path, std::string &out) {
    out.clear();
    FILE *f = fopen(path.c_str(), "rb");
    if (!f) return false;
    char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) out.append(buf, n);
    fclose(f);
    return !out.empty();
}

// Um checkpoint so e considerado integro se traz 'version' e o array
// 'positions' fechado. Arquivo vazio, so com espacos (lixo de queda de energia) ou
// truncado falha neste teste, o que dispara o fallback para o .tmp.
static bool ckptLooksComplete(const std::string &js) {
    if (js.empty()) return false;
    size_t start = 0;
    // Pula BOM UTF-8 se presente (\xEF\xBB\xBF)
    if (js.size() >= 3 && (uint8_t)js[0] == 0xEF && (uint8_t)js[1] == 0xBB && (uint8_t)js[2] == 0xBF) {
        start = 3;
    }
    while (start < js.size() && (js[start] == ' ' || js[start] == '\t' || js[start] == '\n' || js[start] == '\r')) {
        start++;
    }
    if (start >= js.size() || js[start] != '{') return false;

    uint64_t ver = 0;
    if (!jsonGetU64(js, "version", ver) || ver == 0) return false;

    std::string tgt;
    if (!jsonGetString(js, "target", tgt) || tgt.empty()) {
        std::vector<std::string> tgts;
        if (!jsonGetStringArray(js, "targets", tgts) || tgts.empty()) return false;
    }

    size_t vpos = 0;
    if (!jsonFindValue(js, "positions", vpos)) return false;
    if (vpos >= js.size() || js[vpos] != '[') return false;
    size_t closeBracket = js.find(']', vpos);
    if (closeBracket == std::string::npos) return false;

    size_t lastBrace = js.find_last_of('}');
    if (lastBrace == std::string::npos || lastBrace < closeBracket) return false;

    return true;
}

bool KeyAll::loadCheckpoint(bool &fileExists) {

    fileExists = false;
    if (ckptFile.empty()) return false;

    // Lista de candidatos em ordem de prioridade (arquivo do range, e
    // fallback scan_checkpoint.json caso tenha sido gerado pelo server.py)
    std::vector<std::string> candidates;
    candidates.push_back(ckptFile);
    if (ckptFile != "scan_checkpoint.json") {
        candidates.push_back("scan_checkpoint.json");
    }

    std::string js;
    std::string usedFile;
    bool usedTmp = false;

    for (const auto &base : candidates) {
        std::string tmpFile = base + ".tmp";

        // 1) tenta o arquivo principal
        bool haveMain = readWholeFile(base, js);
        if (haveMain && ckptLooksComplete(js)) {
            fileExists = true;
            usedFile   = base;
            break;
        }

        // 2) se o principal nao existe, esta vazio ou incompleto (corrompido por
        //    queda de energia), tenta o .tmp deixado pela ultima gravacao duravel.
        std::string jsTmp;
        if (readWholeFile(tmpFile, jsTmp) && ckptLooksComplete(jsTmp)) {
            printf("[CHECKPOINT] %s ausente/corrompido; recuperando de %s\n",
                   base.c_str(), tmpFile.c_str());
            js         = jsTmp;
            usedTmp    = true;
            fileExists = true;
            usedFile   = base;

            // Promove o .tmp a oficial para as proximas gravacoes
#ifdef WIN64
            MoveFileExA(tmpFile.c_str(), base.c_str(),
                        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
#else
            rename(tmpFile.c_str(), base.c_str());
#endif
            break;
        }

        if (haveMain) {
            // principal existia mas estava corrompido e nao ha .tmp valido
            fileExists = true;
        }
    }

    if (js.empty() || !ckptLooksComplete(js)) {
        if (fileExists) {
            printf("[CHECKPOINT] Arquivo %s esta corrompido/incompleto "
                   "(provavel queda de energia) e nao ha .tmp para recuperar.\n",
                   ckptFile.c_str());
        }
        return false;
    }

    uint64_t ver = 0;
    if (!jsonGetU64(js, "version", ver) || ver != KA_CKPT_VERSION) {
        printf("[CHECKPOINT] Versao incompativel no arquivo %s (esperado %d).\n",
               usedFile.c_str(), KA_CKPT_VERSION);
        return false;
    }

    // ---- alvo (checa target e targets[]) ----
    char thex[41];
    for (int i = 0; i < 20; i++) sprintf(thex + 2*i, "%02x", targetHash[i]);
    thex[40] = 0;

    std::string sTarget;
    bool targetMatched = false;
    if (jsonGetString(js, "target", sTarget)) {
        for (char &c : sTarget) if (c >= 'A' && c <= 'F') c = (char)(c - 'A' + 'a');
        if (sTarget == std::string(thex)) targetMatched = true;
    }
    if (!targetMatched) {
        std::vector<std::string> tgts;
        if (jsonGetStringArray(js, "targets", tgts)) {
            for (auto &t : tgts) {
                for (char &c : t) if (c >= 'A' && c <= 'F') c = (char)(c - 'A' + 'a');
                if (t == std::string(thex)) { targetMatched = true; break; }
            }
        }
    }
    if (!targetMatched) {
        printf("[CHECKPOINT] Alvo diferente!\n");
        printf("             salvo : %s\n", sTarget.c_str());
        printf("             atual : %s\n", thex);
        return false;
    }

    // ---- intervalo de prefixos (comparacao numerica, tolera zeros a esquerda) ----
    std::string sP1s, sP1e;
    if (!jsonGetString(js, "p1s", sP1s) || !jsonGetString(js, "p1e", sP1e)) {
        printf("[CHECKPOINT] Campos 'p1s'/'p1e' ausentes.\n");
        return false;
    }
    Int ckP1s, ckP1e;
    ckP1s.SetBase16((char *)sP1s.c_str());
    ckP1e.SetBase16((char *)sP1e.c_str());
    if (!ckP1s.IsEqual(&prefixStart) || !ckP1e.IsEqual(&prefixEnd)) {
        printf("[CHECKPOINT] Intervalo de prefixos diferente!\n");
        printf("             salvo : %s .. %s\n", sP1s.c_str(), sP1e.c_str());
        printf("             atual : %s .. %s\n",
               prefixStartHex.c_str(), prefixEndHex.c_str());
        return false;
    }

    // ---- tamanho do sufixo (com fallback para formato server.py p2_len + p3_len) ----
    uint64_t sLen = 0;
    if (!jsonGetU64(js, "suffix_len", sLen)) {
        uint64_t p2l = 0, p3l = 0;
        jsonGetU64(js, "p2_len", p2l);
        jsonGetU64(js, "p3_len", p3l);
        sLen = p2l + p3l;
    }
    if ((int)sLen != suffixHexLen) {
        printf("[CHECKPOINT] Tamanho do sufixo diferente (salvo %" PRIu64
               ", atual %d).\n", sLen, suffixHexLen);
        return false;
    }

    // ---- janela de sufixos (para separar faixas de maquinas diferentes) ----
    // Compara p2s/p2e do arquivo com a janela atual. Se diferirem, e o
    // checkpoint de OUTRA faixa: aborta para nao misturar/sobrescrever.
    {
        std::string sP2s, sP2e;
        Int ckS, ckE;
        if (jsonGetString(js, "p2s", sP2s)) ckS.SetBase16((char *)sP2s.c_str());
        else                                ckS.SetInt32(0);
        if (jsonGetString(js, "p2e", sP2e)) ckE.SetBase16((char *)sP2e.c_str());
        else { ckE.Set(&stepD); ckE.SubOne(); }

        if (!ckS.IsEqual(&suffixStart) || !ckE.IsEqual(&suffixEndInc)) {
            printf("[CHECKPOINT] Janela de sufixos diferente!\n");
            printf("             salvo : %s .. %s\n", sP2s.c_str(), sP2e.c_str());
            printf("             atual : %s .. %s\n",
                   padHex(suffixStart.GetBase16(), suffixHexLen).c_str(),
                   padHex(suffixEndInc.GetBase16(), suffixHexLen).c_str());
            printf("             (cada faixa/maquina tem o seu proprio checkpoint)\n");
            return false;
        }
    }

    // ---- modo de varredura (sequencial x aleatorio) ----
    std::string sScan;
    if (!jsonGetString(js, "scan_mode", sScan)) {
        jsonGetString(js, "mode", sScan);
    }
    KA_SCAN_MODE savedMode = (sScan == "random") ? KA_SCAN_RANDOM : KA_SCAN_SEQUENTIAL;
    if (savedMode != scanMode) {
        printf("[CHECKPOINT] Modo de varredura diferente (salvo '%s', atual '%s').\n",
               (savedMode == KA_SCAN_RANDOM) ? "random" : "sequential",
               (scanMode  == KA_SCAN_RANDOM) ? "random" : "sequential");
        printf("             Rode com o mesmo modo para retomar este checkpoint.\n");
        return false;
    }

    // ---- semente do PRP (fixa a permutacao aleatoria) ----
    if (scanMode == KA_SCAN_RANDOM) {
        std::string sSeed;
        if (jsonGetString(js, "seed", sSeed) && !sSeed.empty()) {
            randomSeed = strtoull(sSeed.c_str(), NULL, 16);
        } else {
            uint64_t sd = 0;
            if (jsonGetU64(js, "seed", sd)) randomSeed = sd;
        }
        if (randomSeed == 0) {
            printf("[CHECKPOINT] Semente aleatoria ausente/invalida no arquivo.\n");
            return false;
        }
    }

    // ---- posicoes ----
    std::vector<std::string> pos;
    if (!jsonGetStringArray(js, "positions", pos) || pos.empty()) {
        printf("[CHECKPOINT] Campo 'positions' ausente ou vazio.\n");
        return false;
    }

    std::vector<uint64_t> kdone;
    jsonGetU64Array(js, "keys_done", kdone);

    uint64_t u = 0;
    ckptNbGpu       = jsonGetU64(js, "nb_gpu", u)       ? (int)u : (int)pos.size();
    ckptThreadCount = jsonGetU64(js, "thread_count", u) ? (int)u : 0;

    if (ckptNbGpu > (int)pos.size()) ckptNbGpu = (int)pos.size();
    if (ckptNbGpu > KA_MAX_GPU)      ckptNbGpu = KA_MAX_GPU;

    // positions[] guarda o sufixo ABSOLUTO (ou a chave completa de 256 bits do server.py).
    // abs.Div(&stepD, &suf) extrai suf = abs mod stepD de forma transparente para ambos!
    bool minSet = false;
    for (int i = 0; i < ckptNbGpu; i++) {
        Int abs;
        abs.SetBase16((char *)pos[i].c_str());
        Int suf;
        abs.Div(&stepD, &suf);   // garante suf = abs mod stepD

        // offset = suf - suffixStart
        if (suf.IsLower(&suffixStart)) {
            resumeSuffix[i].SetInt32(0);
        } else {
            resumeSuffix[i].Set(&suf);
            resumeSuffix[i].Sub(&suffixStart);
        }
        if (!minSet || resumeSuffix[i].IsLower(&resumeMinSuffix)) {
            resumeMinSuffix.Set(&resumeSuffix[i]);
            minSet = true;
        }
    }

    for (int i = 0; i < ckptNbGpu; i++)
        resumeKeysGpu[i] = (i < (int)kdone.size()) ? kdone[i] : 0;

    // wave_pos[] (modo aleatorio): quantos blocos cada GPU ja sorteou
    std::vector<uint64_t> wpos;
    jsonGetU64Array(js, "wave_pos", wpos);
    for (int i = 0; i < ckptNbGpu; i++)
        resumeWavePos[i] = (i < (int)wpos.size()) ? wpos[i] : (uint64_t)i;

    resumeKeysTotal = 0;
    if (!jsonGetU64(js, "total_iter", resumeKeysTotal)) {
        for (size_t i = 0; i < kdone.size(); i++) resumeKeysTotal += kdone[i];
    }
    jsonGetDouble(js, "elapsed", resumeElapsed);
    if (resumeElapsed < 0.0) resumeElapsed = 0.0;

    std::string ts;
    jsonGetString(js, "timestamp", ts);

    ckptLoaded = true;

    setConsoleGreen();
    printf("\n\033[1;32m[CHECKPOINT] Carregado: %s\033[0m\n", ckptFile.c_str());
    printf("             \033[1;32mSalvo em      : %s\033[0m\n", ts.c_str());
    printf("             \033[1;32mChaves feitas : %s\033[0m\n", groupDigits(resumeKeysTotal).c_str());
    printf("             \033[1;32mTempo anterior: %.1f s\033[0m\n", resumeElapsed);
    printf("             \033[1;32mGPUs / threads: %d / %d\033[0m\n", ckptNbGpu, ckptThreadCount);
    for (int i = 0; i < ckptNbGpu; i++) {
        Int absi;
        absoluteSuffix(resumeSuffix[i], absi);   // mostra o sufixo REAL
        printf("             \033[1;32mGPU %d retoma no sufixo %s\033[0m\n", i,
               padHex(absi.GetBase16(), suffixHexLen).c_str());
    }
    resetConsoleColor();
    fflush(stdout);
    return true;
}

// -----------------------------------------------------------------------------------------
// resolveStartSuffix
// Sem checkpoint : GPU i comeca em i*nbThread.
// Com checkpoint :
//   - mesmo layout (mesmas GPUs e mesmo nbThread) -> retoma exatamente onde parou;
//   - layout diferente -> refaz a divisao a partir do MENOR sufixo pendente.
//     Nada abaixo desse minimo ficou de fora, so ha um pouco de retrabalho nas
//     GPUs que estavam mais adiantadas.
// -----------------------------------------------------------------------------------------
void KeyAll::resolveStartSuffix(int threadId, int nbThread, Int &suffixBase) {

    if (!ckptLoaded) {
        suffixBase.SetInt32(0);
        suffixBase.Add((uint64_t)threadId * (uint64_t)nbThread);
        return;
    }

    bool sameLayout = (ckptNbGpu == nbGPUTotal) &&
                      (ckptThreadCount == nbThread) &&
                      (threadId < ckptNbGpu);

    if (sameLayout) {
        suffixBase.Set(&resumeSuffix[threadId]);
        return;
    }

#ifdef WIN64
    WaitForSingleObject(ghMutex, INFINITE);
#else
    pthread_mutex_lock(&ghMutex);
#endif
    if (!ckptWarned) {
        ckptWarned = true;
        printf("\n[CHECKPOINT] Layout diferente do checkpoint "
               "(salvo: %d GPU x %d threads | atual: %d GPU x %d threads).\n",
               ckptNbGpu, ckptThreadCount, nbGPUTotal, nbThread);
        printf("             Retomando do menor sufixo pendente (%s) para nao\n",
               padHex(resumeMinSuffix.GetBase16(), suffixHexLen).c_str());
        printf("             deixar buracos. Um pouco de retrabalho e esperado.\n");
        fflush(stdout);
    }
#ifdef WIN64
    ReleaseMutex(ghMutex);
#else
    pthread_mutex_unlock(&ghMutex);
#endif

    suffixBase.Set(&resumeMinSuffix);
    suffixBase.Add((uint64_t)threadId * (uint64_t)nbThread);
}

// =========================================================================================
//  MODO ALEATORIO - permutacao pseudoaleatoria (PRP) sobre indices de bloco
//
//  Ideia: em vez de embaralhar/armazenar a lista de sufixos (impossivel para
//  16^14 valores), usamos uma FUNCAO BIJETORA perm(i) que mapeia o i-esimo
//  bloco sorteado para um indice de bloco embaralhado, sem repetir e cobrindo
//  todos. Assim o checkpoint continua salvando um unico numero (quantos blocos
//  ja sairam) + a semente.
//
//  A bijecao e uma cifra de Feistel de 4 rodadas sobre 'prpBits' bits. Como
//  Feistel e sempre bijetora, ela permuta {0..2^prpBits-1}. Usamos "cycle
//  walking": se perm(i) cair fora de [0, nbBlocks), aplicamos de novo ate cair
//  dentro. Isso mantem a bijecao exatamente sobre [0, nbBlocks).
// =========================================================================================

// mistura 32 bits (finalizer do MurmurHash3), com a semente e o numero da rodada
static inline uint32_t kaMix32(uint32_t x, uint64_t seed, uint32_t round) {
    x ^= (uint32_t)(seed >> (round * 8)) ^ (round * 0x9E3779B9u);
    x ^= x >> 16; x *= 0x85EBCA6Bu;
    x ^= x >> 13; x *= 0xC2B2AE35u;
    x ^= x >> 16;
    return x;
}

// -----------------------------------------------------------------------------------------
// computeBlockLayout
// stride = nbThread * nbGPU. Define quantos blocos existem e o tamanho do
// dominio do Feistel (menor potencia de 2 par de bits >= nbBlocks).
// -----------------------------------------------------------------------------------------
void KeyAll::computeBlockLayout(uint64_t stride) {

    // Um SUPER-bloco cobre (blocksPerLaunch * stride) sufixos consecutivos.
    // nbBlocks = ceil(nbSuffix / superStride).
    uint64_t superStride = stride * (uint64_t)blocksPerLaunch;

    Int ns(&nbSuffix);
    Int st; st.SetInt32(0); st.Add(superStride);

    Int q(&ns);
    q.Div(&st, NULL);          // q = floor(nbSuffix / superStride)
    // ajuste de teto
    Int chk(&q); chk.Mult(superStride);
    if (!chk.IsEqual(&ns)) q.AddOne();

    nbBlocks = q.bits64[0];
    if (q.bits64[1] || q.bits64[2] || q.bits64[3]) {
        // absurdamente grande: limita (nunca acontece nos ranges praticos)
        nbBlocks = 0xFFFFFFFFFFFFFFFFULL;
    }
    if (nbBlocks == 0) nbBlocks = 1;

    // prpBits = menor numero PAR de bits com 2^prpBits >= nbBlocks
    prpBits = 2;
    while (prpBits < 62 && ((uint64_t)1 << prpBits) < nbBlocks) prpBits += 2;
    prpMask = ((uint64_t)1 << prpBits) - 1;
}

// -----------------------------------------------------------------------------------------
// prpPermute
// Feistel balanceado de 4 rodadas sobre prpBits bits + cycle walking para
// restringir a imagem a [0, nbBlocks).
// -----------------------------------------------------------------------------------------
uint64_t KeyAll::prpPermute(uint64_t index) const {

    if (nbBlocks <= 1) return 0;

    int      half  = prpBits / 2;
    uint32_t hmask = ((uint32_t)1 << half) - 1;

    uint64_t x = index & prpMask;

    do {
        uint32_t l = (uint32_t)(x >> half) & hmask;
        uint32_t r = (uint32_t)(x)          & hmask;

        for (uint32_t round = 0; round < 4; round++) {
            uint32_t nl = r;
            uint32_t nr = l ^ (kaMix32(r, randomSeed, round) & hmask);
            l = nl; r = nr;
        }
        x = (((uint64_t)l << half) | r) & prpMask;

    } while (x >= nbBlocks);   // cycle walking

    return x;
}

// -----------------------------------------------------------------------------------------
// suffixOfBlock: sufixo inicial de um SUPER-bloco
//   = superIdx * (blocksPerLaunch * stride)
// -----------------------------------------------------------------------------------------
void KeyAll::suffixOfBlock(uint64_t blockIdx, uint64_t stride, Int &out) const {
    // Retorna OFFSET dentro da janela (base 0). suffixStart e somado depois em
    // getGPUStartingKeys. Para exibir/gravar o sufixo REAL use absoluteSuffix().
    out.SetInt32(0);
    out.Add(blockIdx);
    out.Mult(stride * (uint64_t)blocksPerLaunch);
}

// -----------------------------------------------------------------------------------------
// absoluteSuffix: OFFSET (base interna 0..nbSuffix-1) -> sufixo REAL da janela
//   real = suffixStart + offset
// -----------------------------------------------------------------------------------------
void KeyAll::absoluteSuffix(const Int &offset, Int &out) const {
    out.Set((Int *)&offset);
    out.Add((Int *)&suffixStart);
}

// -----------------------------------------------------------------------------------------
// CheckpointName
// UM ARQUIVO POR RANGE: o nome carrega o alvo (8 primeiros digitos do hash160),
// o intervalo de prefixos e o tamanho do sufixo.
//
//   keyall_95a156cd_8000-ffff_s6.json     <- 40 bits, prefixos 8000..ffff
//   keyall_20d45a6a_4000-4fff_s14.json    <- 71 bits, prefixos 4000..4fff
//
// Consequencias praticas:
//   - trocar de range/alvo NAO sobrescreve o progresso do range anterior;
//   - um range novo simplesmente nao tem arquivo -> comeca do zero;
//   - --resume sempre pega o arquivo certo, sem precisar decorar nomes.
// -----------------------------------------------------------------------------------------
std::string KeyAll::CheckpointName(const std::string &hash160Hex,
                                   const std::string &prefixStartHex,
                                   const std::string &prefixEndHex,
                                   int                suffixHexLen,
                                   KA_SCAN_MODE       scanMode,
                                   const std::string &suffixStartHex,
                                   const std::string &suffixEndHex)
{
    std::string h = hash160Hex, a = prefixStartHex, b = prefixEndHex;
    for (char &c : h) if (c >= 'A' && c <= 'F') c = (char)(c - 'A' + 'a');
    for (char &c : a) if (c >= 'A' && c <= 'F') c = (char)(c - 'A' + 'a');
    for (char &c : b) if (c >= 'A' && c <= 'F') c = (char)(c - 'A' + 'a');
    if (h.size() > 8) h = h.substr(0, 8);

    // Sufixo do nome distingue o modo: sequencial e aleatorio tem checkpoints
    // separados (progresso incompativel entre eles).
    std::string tag = (scanMode == KA_SCAN_RANDOM) ? "_rnd" : "";

    // Janela de sufixos: cada faixa (cada maquina) tem o seu proprio arquivo.
    // Ex: PC1 com --suffix-start 00.. e PC2 com --suffix-start e0.. nao se
    // sobrescrevem, pois o nome carrega o inicio-fim da faixa.
    std::string win;
    if (!suffixStartHex.empty() || !suffixEndHex.empty()) {
        std::string ss = suffixStartHex.empty() ? "0" : suffixStartHex;
        std::string se = suffixEndHex.empty()   ? "f" : suffixEndHex;
        for (char &c : ss) if (c >= 'A' && c <= 'F') c = (char)(c - 'A' + 'a');
        for (char &c : se) if (c >= 'A' && c <= 'F') c = (char)(c - 'A' + 'a');
        win = "_w" + ss + "-" + se;
    }

    return "keyall_" + h + "_" + a + "-" + b + "_s" +
           std::to_string(suffixHexLen) + win + tag + ".json";
}

// -----------------------------------------------------------------------------------------
// ListCheckpoints
// Varre os .json do diretorio e mostra os que sao checkpoints do KeyAll
// ("source": "keyall"), com o progresso de cada range.
// -----------------------------------------------------------------------------------------
void KeyAll::ListCheckpoints(const std::string &dir) {

    std::vector<std::string> files;

#ifdef WIN64
    WIN32_FIND_DATAA fd;
    std::string pat = dir + "\\*.json";
    HANDLE hf = FindFirstFileA(pat.c_str(), &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
                files.push_back(std::string(fd.cFileName));
        } while (FindNextFileA(hf, &fd));
        FindClose(hf);
    }
    std::string sep = "\\";
#else
    DIR *d = opendir(dir.c_str());
    if (d) {
        struct dirent *e;
        while ((e = readdir(d)) != NULL) {
            std::string n(e->d_name);
            if (n.size() > 5 && n.compare(n.size() - 5, 5, ".json") == 0)
                files.push_back(n);
        }
        closedir(d);
    }
    std::string sep = "/";
#endif

    std::sort(files.begin(), files.end());

    printf("\n=====================================================\n");
    printf("  Checkpoints do KeyAll em: %s\n", dir.c_str());
    printf("=====================================================\n");

    int shown = 0;

    for (size_t k = 0; k < files.size(); k++) {

        std::string path = (dir == ".") ? files[k] : (dir + sep + files[k]);

        FILE *f = fopen(path.c_str(), "rb");
        if (!f) continue;
        std::string js;
        char buf[4096];
        size_t n;
        while ((n = fread(buf, 1, sizeof(buf), f)) > 0) js.append(buf, n);
        fclose(f);

        std::string src;
        if (!jsonGetString(js, "source", src) || src != "keyall") continue;

        std::string tgt, p1s, p1e, ts, spaceStr, fin;
        uint64_t    sLen = 0, nbPfx = 0, totalIter = 0, nbGpu = 0, thr = 0;
        double      elapsed = 0.0;
        std::vector<std::string> pos;

        jsonGetString(js, "target", tgt);
        jsonGetString(js, "p1s", p1s);
        jsonGetString(js, "p1e", p1e);
        jsonGetString(js, "timestamp", ts);
        jsonGetString(js, "total_space", spaceStr);
        jsonGetU64(js, "suffix_len", sLen);
        jsonGetU64(js, "nb_prefix", nbPfx);
        jsonGetU64(js, "total_iter", totalIter);
        jsonGetU64(js, "nb_gpu", nbGpu);
        jsonGetU64(js, "thread_count", thr);
        jsonGetDouble(js, "elapsed", elapsed);
        jsonGetStringArray(js, "positions", pos);

        double space = spaceStr.empty() ? 0.0 : strtod(spaceStr.c_str(), NULL);
        double pct   = (space > 0.0) ? ((double)totalIter / space) * 100.0 : 0.0;
        if (pct > 100.0) pct = 100.0;

        // sufixo pendente da GPU 0, sem os zeros a esquerda de 256 bits
        std::string curSuf = "-";
        if (!pos.empty()) {
            Int v;
            v.SetBase16((char *)pos[0].c_str());
            curSuf = padHex(v.GetBase16(), (int)sLen);
        }

        shown++;
        setConsoleGreen();
        printf("\n\033[1;32m[%d] %s\033[0m\n", shown, files[k].c_str());
        resetConsoleColor();
        printf("    Alvo         : %s\n", tgt.c_str());
        printf("    Prefixos     : %s .. %s   (%" PRIu64 ")\n",
               p1s.c_str(), p1e.c_str(), nbPfx);
        printf("    Sufixo       : %" PRIu64 " digitos hex\n", sLen);
        setConsoleGreen();
        printf("    \033[1;32mProgresso    : %s de %s  (%.4f%%)\033[0m\n",
               groupDigits(totalIter).c_str(),
               space > 0.0 ? groupDigits((uint64_t)space).c_str() : "?", pct);
        resetConsoleColor();
        printf("    Tempo        : %.1f s\n", elapsed);
        setConsoleGreen();
        printf("    \033[1;32mProximo suf. : %s   (GPU 0 - retoma daqui)\033[0m\n", curSuf.c_str());
        resetConsoleColor();
        printf("    Layout       : %" PRIu64 " GPU x %" PRIu64 " threads\n", nbGpu, thr);
        printf("    Salvo em     : %s\n", ts.c_str());
        setConsoleGreen();
        printf("    \033[1;32mRetomar      : KeyAll --hash %s --prefix %s:%s --suffix %" PRIu64
               " --gpu --resume\033[0m\n",
               tgt.c_str(), p1s.c_str(), p1e.c_str(), sLen);
        resetConsoleColor();
    }

    if (shown == 0)
        printf("\n  (nenhum checkpoint encontrado)\n");

    printf("\n=====================================================\n\n");
}

// -----------------------------------------------------------------------------------------
// FindKeyGPU
// -----------------------------------------------------------------------------------------
void KeyAll::FindKeyGPU(KA_TH_PARAM *ph) {

    ph->isRunning  = true;
    ph->hasStarted = false;

    GPUEngineKeyAll gpu(ph->gridSizeX, ph->gridSizeY, ph->gpuId, maxFound);
    if (gpu.deviceName.empty()) {
        printf("[GPU %d] Falha na inicializacao.\n", ph->gpuId);
        ph->isRunning = false;
        ph->finished  = true;
        return;
    }

    printf("[GPU %d] %s\n", ph->gpuId, gpu.deviceName.c_str());
    fflush(stdout);

    int nbThread  = gpu.GetNbThread();
    int groupSize = gpu.GetGroupSize();

    // ---- Tabela de multiplos do passo D ----
    Point *table = new Point[KA_TABLE_SIZE];
    Point  tGroup;
    buildStepTable(groupSize, table, tGroup);

    // ---- Avanco de sufixo ----
    // SEQUENCIAL: cada wave a thread pula nbGPU*nbThread sufixos (a GPU faz isso
    //   sozinha somando tSuffix, sem intervencao da CPU -> maxima velocidade).
    // RANDOM: os blocos nao sao consecutivos, entao a CPU recalcula os pontos
    //   de partida a cada wave (getGPUStartingKeys) e reenvia com SetKeys. O
    //   avanco interno da GPU (tSuffix) nao e usado nesse caso.
    uint64_t suffixStride = (uint64_t)nbThread * (uint64_t)nbGPUTotal;
    Int kStride;
    kStride.SetInt32(0);
    kStride.Add(suffixStride);
    Point tSuffix = secp->ComputePublicKey(&kStride);

    // Layout de blocos do modo aleatorio (uma vez, todas as GPUs concordam)
    if (scanMode == KA_SCAN_RANDOM)
        computeBlockLayout(suffixStride);

    if (!gpu.SetCartesianParams(table, tGroup, tSuffix, nbPrefix)) {
        printf("[GPU %d] Falha ao carregar parametros do produto cartesiano.\n", ph->gpuId);
        delete[] table;
        ph->isRunning = false;
        ph->finished  = true;
        return;
    }
    delete[] table;

    Int   *keys = new Int[nbThread];
    Point *p    = new Point[nbThread];

    gpu.SetTargetHash(targetHash);

    std::vector<KA_ITEM> foundItems;
    uint64_t localCount = 0;

    Int suffixBase;
    Int curSuffix;

    // =========================================================================
    // MODO ALEATORIO
    // =========================================================================
    if (scanMode == KA_SCAN_RANDOM) {

        // Passo do contador de blocos desta GPU: as GPUs se intercalam no
        // espaco permutado (GPU g visita wavePos = g, g+nbGPU, g+2*nbGPU, ...).
        uint64_t waveStep = (uint64_t)nbGPUTotal;
        uint64_t wp = (uint64_t)ph->threadId;

        if (ckptLoaded) {
            if (ckptNbGpu == nbGPUTotal && ckptThreadCount == nbThread && ph->threadId < ckptNbGpu) {
                // Layout identico: retomada exata por GPU
                wp = resumeWavePos[ph->threadId];
            } else {
                // Layout diferente (ex: outro PC com GPU diferente ou contagem diferente de GPUs):
                // Encontra o maximo de blocos concluidos no checkpoint
                uint64_t maxBlocksDone = 0;
                for (int g = 0; g < ckptNbGpu; g++) {
                    if (resumeWavePos[g] > maxBlocksDone)
                        maxBlocksDone = resumeWavePos[g];
                }
                wp = maxBlocksDone + (uint64_t)ph->threadId;
                printf("[GPU %d] Layout adaptado do checkpoint: retomando no bloco %" PRIu64 "\n",
                       ph->gpuId, wp);
                fflush(stdout);
            }
        }

        // Kernel classico (1 sub-bloco por lancamento). A velocidade vem do
        // PIPELINE abaixo, nao de empacotar varios blocos num kernel gigante.
        gpu.SetBlocksPerLaunch(1);

        printf("[GPU %d] Preparando %d pontos (modo ALEATORIO, seed "
               "0x%016" PRIx64 ", %" PRIu64 " blocos)...\n",
               ph->gpuId, nbThread, randomSeed, nbBlocks);
        fflush(stdout);

        ph->hasStarted = true;

        // ---------------------------------------------------------------------
        // PIPELINE DUPLO ASSINCRONO EXTREMO (Saturacao 100% da GPU)
        //
        // Elimina totalmente o tempo ocioso da GPU entre waves:
        // 1. Enquanto o kernel N executa nos SMs da GPU:
        //    a) CPU calcula os pontos do bloco N+1 (getGPUStartingKeys).
        //    b) CPU faz PreloadKeysAsync(pB), transferindo os pontos via DMA
        //       pelo streamCopy (PCIe em paralelo a computacao da GPU).
        //    c) CPU enfileira o kernel N+1 no streamCompute sincronizado com o evento.
        //       Assim que o kernel N termina, o hardware da GPU inicia N+1 em 0.0µs!
        // 2. CPU faz LaunchRead(foundItems) para ler os resultados do kernel N
        //    com polling hibrido spin/yield de latencia zero (sem sleep timer jitter).
        // 3. CPU processa acertos e grava checkpoint do bloco N concluido.
        // ---------------------------------------------------------------------
        Point *pOrig0 = p;
        Point *pOrig1 = new Point[nbThread];
        Int   *kOrig0 = keys;
        Int   *kOrig1 = new Int[nbThread];

        Point *pA = pOrig0;                  // buffer do bloco em voo
        Point *pB = pOrig1;                  // buffer do proximo bloco
        Int   *keysA = kOrig0;
        Int   *keysB = kOrig1;
        Int    suffixA, suffixB;

        // Prepara e lanca o primeiro bloco (N = wave 0)
        suffixOfBlock(prpPermute(wp), suffixStride, suffixA);
        getGPUStartingKeys(suffixA, nbThread, groupSize, keysA, pA);
        gpu.SetKeys(pA);
        uint64_t wpInFlight = wp;
        wp += waveStep;

        // Publica estado inicial imediatamente: se um checkpoint for gravado
        // ou se o usuario der Ctrl+C logo no inicio, o estado ja e valido.
        Int absInit;
        absoluteSuffix(suffixA, absInit);
        curSuffix.Set(&absInit);
        wavePos[ph->threadId] = wpInFlight;
        publishCkptState(ph->threadId, absInit, localCount, nbThread);
        if (ph->threadId == 0)
            curSuffixLow.store(absInit.bits64[0]);

        while (!found.load() && !g_kaInterrupt.load()) {

            // Enquanto o kernel N roda na GPU: prepara N+1 no buffer B (se houver e nao interrompido)
            bool haveNext = (wp < nbBlocks) && !g_kaInterrupt.load();
            if (haveNext) {
                suffixOfBlock(prpPermute(wp), suffixStride, suffixB);
                getGPUStartingKeys(suffixB, nbThread, groupSize, keysB, pB);

                // Dispara DMA assincrono via PCIe no streamCopy
                gpu.PreloadKeysAsync(pB);

                // Enfileira kernel N+1 imediatamente no streamCompute
                gpu.LaunchNextPipelined();
            }

            // Colhe o resultado do kernel N (que rodou em paralelo a preparacao e upload de N+1)
            gpu.LaunchRead(foundItems);

            for (auto &it : foundItems) {
                if ((int)it.thId >= nbThread) continue;
                if (checkAndSaveKey(keysA[it.thId], it.prefixOff, it.mode,
                                    it.subBlock, suffixStride)) {
                    found.store(true);
                    break;
                }
            }

            // Contabiliza o bloco N recem-lido.
            // Publica o sufixo ABSOLUTO (suffixStart + offset), para o display
            // e o checkpoint mostrarem o valor real da janela.
            Int absSuf;
            absoluteSuffix(suffixA, absSuf);
            curSuffix.Set(&absSuf);
            wavePos[ph->threadId] = wpInFlight + waveStep;
            localCount += (uint64_t)nbThread * (uint64_t)nbPrefix;
            counters[ph->threadId] = localCount;
            publishCkptState(ph->threadId, curSuffix, localCount, nbThread);
            if (ph->threadId == 0)
                curSuffixLow.store(curSuffix.bits64[0]);

            if (found.load() || !haveNext) break;

            // Avanca para o proximo bloco (que ja esta rodando na GPU!)
            wpInFlight = wp;
            wp += waveStep;

            Point *tp = pA; pA = pB; pB = tp;
            Int   *tk = keysA; keysA = keysB; keysB = tk;
            suffixA.Set(&suffixB);
        }

        // Se houve interrupcao (Ctrl+C) e o bloco seguinte ja estava em voo na GPU,
        // drena-o para colher eventuais achados e salvar o checkpoint exato.
        if (gpu.HasInFlight() && !found.load()) {
            gpu.LaunchRead(foundItems);
            for (auto &it : foundItems) {
                if ((int)it.thId >= nbThread) continue;
                if (checkAndSaveKey(keysA[it.thId], it.prefixOff, it.mode,
                                    it.subBlock, suffixStride)) {
                    found.store(true);
                    break;
                }
            }
            Int absSuf;
            absoluteSuffix(suffixA, absSuf);
            curSuffix.Set(&absSuf);
            wavePos[ph->threadId] = wpInFlight + waveStep;
            localCount += (uint64_t)nbThread * (uint64_t)nbPrefix;
            counters[ph->threadId] = localCount;
            publishCkptState(ph->threadId, curSuffix, localCount, nbThread);
            if (ph->threadId == 0)
                curSuffixLow.store(curSuffix.bits64[0]);
        }

        // Libera as DUAS alocacoes pelos enderecos originais (independente de
        // como pA/pB/keysA/keysB apontam apos as trocas).
        delete[] pOrig0;
        delete[] pOrig1;
        delete[] kOrig0;
        delete[] kOrig1;
        ph->isRunning = false;
        ph->finished  = true;
        return;
    }

    // =========================================================================
    // MODO SEQUENCIAL (comportamento original)
    // =========================================================================

    // ---- Sufixo inicial desta GPU (checkpoint ou do zero) ----
    resolveStartSuffix(ph->threadId, nbThread, suffixBase);

    if (ckptLoaded) {
        Int absStart;
        absoluteSuffix(suffixBase, absStart);
        printf("[GPU %d] Retomando no sufixo %s\n", ph->gpuId,
               padHex(absStart.GetBase16(), suffixHexLen).c_str());
        fflush(stdout);
    }

    // Se o checkpoint ja cobriu todo o espaco nao ha nada a fazer
    if (!suffixBase.IsLower(&nbSuffix)) {
        printf("[GPU %d] Espaco de sufixos ja esgotado pelo checkpoint.\n", ph->gpuId);
        ph->hasStarted = true;
        ph->isRunning  = false;
        ph->finished   = true;
        delete[] keys;
        delete[] p;
        return;
    }

    printf("[GPU %d] Preparando %d pontos de partida...\n", ph->gpuId, nbThread);
    fflush(stdout);

    getGPUStartingKeys(suffixBase, nbThread, groupSize, keys, p);

    gpu.SetKeys(p);   // lanca o primeiro kernel

    ph->hasStarted = true;

    // Sufixos ja processados por esta GPU
    Int suffixDone;
    suffixDone.SetInt32(0);

    // curSuffix e o OFFSET corrente (base interna, usado no teste de fim de
    // janela). absSuf e o sufixo ABSOLUTO (suffixStart + offset) publicado.
    curSuffix.Set(&suffixBase);

    Int absSuf;
    absoluteSuffix(curSuffix, absSuf);

    // Estado inicial: se um checkpoint for gravado antes da 1a wave terminar,
    // ele precisa apontar para o sufixo de partida.
    publishCkptState(ph->threadId, absSuf, localCount, nbThread);

    // Idem para o display, senao o 1o status de um --resume mostraria 000000
    if (ph->threadId == 0)
        curSuffixLow.store(absSuf.bits64[0]);

    while (!found.load() && !g_kaInterrupt.load() && curSuffix.IsLower(&nbSuffix)) {

        gpu.Launch(foundItems);

        for (auto &it : foundItems) {
            if ((int)it.thId >= nbThread) continue;
            if (checkAndSaveKey(keys[it.thId], it.prefixOff, it.mode,
                                it.subBlock, suffixStride)) {
                found.store(true);
                break;
            }
        }

        // Avanca cada thread para o proximo sufixo dela
        // (a GPU ja avancou os pontos internamente pelo mesmo valor)
        for (int i = 0; i < nbThread; i++)
            keys[i].Add(suffixStride);

        curSuffix.Add(suffixStride);
        suffixDone.Add((uint64_t)nbThread);

        // Chaves testadas nesta chamada = nbThread sufixos * NP prefixos
        localCount += (uint64_t)nbThread * (uint64_t)nbPrefix;
        counters[ph->threadId] = localCount;

        // Estado para o checkpoint: curSuffix e o proximo sufixo (offset) NAO
        // verificado; publicamos o ABSOLUTO. Retomar daqui nao deixa buraco
        // nem perde chave.
        absoluteSuffix(curSuffix, absSuf);
        publishCkptState(ph->threadId, absSuf, localCount, nbThread);

        // Publica o sufixo corrente para o display (GPU 0 apenas)
        if (ph->threadId == 0)
            curSuffixLow.store(absSuf.bits64[0]);
    }

    delete[] keys;
    delete[] p;

    ph->isRunning = false;
    ph->finished  = true;
}

// -----------------------------------------------------------------------------------------
// Search
// -----------------------------------------------------------------------------------------
void KeyAll::Search(std::vector<int> &gpuIds, std::vector<int> &gridSize) {

    int nbGPU = (int)gpuIds.size();
    if (nbGPU == 0) {
        printf("Erro: nenhuma GPU especificada.\n");
        return;
    }
    if (nbGPU > KA_MAX_GPU) {
        printf("Erro: maximo de %d GPUs.\n", KA_MAX_GPU);
        return;
    }
    nbGPUTotal = nbGPU;

    // ---- Ctrl+C grava o checkpoint antes de sair ----
    g_kaInterrupt.store(false);
    signal(SIGINT,  kaSignalHandler);
    signal(SIGTERM, kaSignalHandler);

    // ---- Checkpoint: verificacao e retomada automatica ----
    if (!ckptFile.empty()) {
        bool exists = false;
        if (ckptResume) {
            // Retomada explicita (--resume)
            if (!loadCheckpoint(exists)) {
                if (exists) {
                    printf("\n[ERRO] O checkpoint '%s' nao corresponde a esta busca.\n",
                           ckptFile.c_str());
                    printf("       Nada foi alterado. Use --checkpoint <outro.json> ou\n");
                    printf("       remova/renomeie o arquivo antes de rodar sem --resume.\n\n");
                    return;
                }
                printf("\n[CHECKPOINT] '%s' nao existe: comecando do zero.\n",
                       ckptFile.c_str());
            } else {
                setConsoleGreen();
                printf("\n\033[1;32m[CHECKPOINT] Retomando busca do checkpoint: '%s' (%s chaves salvas)...\033[0m\n\n",
                       ckptFile.c_str(), groupDigits(resumeKeysTotal).c_str());
                resetConsoleColor();
            }
        } else {
            // Usuario nao passou --resume: checa se ja existe checkpoint compativel salvo
            if (loadCheckpoint(exists)) {
                setConsoleGreen();
                printf("\n\033[1;32m[CHECKPOINT] Checkpoint existente detectado: '%s' (%s chaves salvas).\033[0m\n",
                       ckptFile.c_str(), groupDigits(resumeKeysTotal).c_str());
                printf("             \033[1;32mRetomando busca automaticamente de onde parou...\033[0m\n");
                resetConsoleColor();
                printf("             (Para reiniciar do zero, use --no-checkpoint ou apague o arquivo)\n\n");
            } else if (exists) {
                // Arquivo existe mas pertence a outra busca
                printf("\n[ERRO] O arquivo '%s' ja existe mas pertence a outra busca.\n",
                       ckptFile.c_str());
                printf("       Para nao sobrescrever dados de outro range, use --checkpoint <outro.json>\n");
                printf("       ou passe --no-checkpoint.\n\n");
                return;
            }
        }
    }

    // Se um checkpoint foi carregado e a grade esta em auto (-1),
    // ajusta para o numero de threads do checkpoint para casar o layout exato.
    if (ckptLoaded && ckptThreadCount > 0 && (ckptThreadCount % 128 == 0)) {
        for (int i = 0; i < nbGPU; i++) {
            if ((int)gridSize.size() >= i * 2 + 1 && gridSize[i * 2] == -1) {
                gridSize[i * 2]     = ckptThreadCount / 128;
                gridSize[i * 2 + 1] = 128;
            }
        }
    }

    // ---- Cabecalho ----
    printf("\n");
    printf("=====================================================\n");
    printf("  KeyAll - Produto Cartesiano prefixo x sufixo (GPU)\n");
    printf("=====================================================\n");
    printf("[*] Hash Alvo (160-bit):\n    ");
    for (int i = 0; i < 20; i++) printf("%02x", targetHash[i]);
    printf("\n");
    printf("[*] Prefixos : %s .. %s   (%u prefixos)\n",
           padHex(prefixStart.GetBase16(), (int)prefixStart.GetBase16().size()).c_str(),
           padHex(prefixEnd.GetBase16(),   (int)prefixEnd.GetBase16().size()).c_str(),
           nbPrefix);
    if (suffixWindowed) {
        printf("[*] Sufixos  : %s .. %s   (JANELA de %s sufixos)\n",
               padHex(suffixStart.GetBase16(),  suffixHexLen).c_str(),
               padHex(suffixEndInc.GetBase16(), suffixHexLen).c_str(),
               nbSuffix.GetBase10().c_str());
    } else {
        printf("[*] Sufixos  : %s .. %s   (16^%d sufixos)\n",
               std::string(suffixHexLen, '0').c_str(),
               std::string(suffixHexLen, 'f').c_str(),
               suffixHexLen);
    }
    printf("[*] Espaco total: %s chaves\n", totalSpace.GetBase10().c_str());
    printf("[*] Cada sufixo e cruzado contra TODOS os %u prefixos\n", nbPrefix);
    printf("[*] GPUs: %d\n", nbGPU);
    if (ckptFile.empty()) {
        printf("[*] Checkpoint: desabilitado\n");
    } else {
        printf("[*] Checkpoint: %s  (a cada %ds)", ckptFile.c_str(), ckptInterval);
        if (ckptLoaded) {
            setConsoleGreen();
            printf("  \033[1;32m[RETOMADO DE ONDE PAROU]\033[0m\n");
            printf("\033[1;32m[*] Progresso herdado: %s chaves | %.1f s\033[0m\n",
                   groupDigits(resumeKeysTotal).c_str(), resumeElapsed);
            resetConsoleColor();
        } else {
            printf("\n");
        }
    }
    printf("=====================================================\n\n");
    fflush(stdout);

    KA_TH_PARAM *params = new KA_TH_PARAM[nbGPU];
    for (int i = 0; i < nbGPU; i++) {
        params[i].obj       = this;
        params[i].threadId  = i;
        params[i].isRunning = false;
        params[i].hasStarted= false;
        params[i].finished  = false;
        params[i].gpuId     = gpuIds[i];
        params[i].gridSizeX = (gridSize.size() >= (size_t)(i*2+1)) ? gridSize[i*2]   : -1;
        params[i].gridSizeY = (gridSize.size() >= (size_t)(i*2+2)) ? gridSize[i*2+1] : 128;
    }

#ifdef WIN64
    HANDLE *hThreads = new HANDLE[nbGPU];
    for (int i = 0; i < nbGPU; i++)
        hThreads[i] = CreateThread(NULL, 0, _threadGPU, &params[i], 0, NULL);
#else
    pthread_t *threads = new pthread_t[nbGPU];
    for (int i = 0; i < nbGPU; i++)
        pthread_create(&threads[i], NULL, _threadGPU, &params[i]);
#endif

    // Espera cada thread ou iniciar de fato, ou terminar por falha
    bool allReady = false;
    while (!allReady) {
        allReady = true;
        for (int i = 0; i < nbGPU; i++)
            if (!params[i].hasStarted && !params[i].finished) { allReady = false; break; }
        if (allReady) break;
        Timer::SleepMillis(50);
    }

    startTime = Timer::get_tick();
    double lastSave = startTime;

    // ---- Thread de checkpoint em background ----------------------------------------
    // Toda a I/O de disco (fwrite + fsync/_commit + rename) ocorre aqui, fora
    // do loop principal. O loop principal acorda a thread com notify_one() e
    // volta imediatamente para o SleepMillis/printStatus sem nenhuma espera de
    // disco. Latencia adicionada ao loop: < 2 us (lock + notify).
    // ---------------------------------------------------------------------------------
    if (!ckptFile.empty()) {
        ckptPending = false;
        ckptFinal   = false;
        ckptBgStop  = false;

        ckptThread = std::thread([this]() {
            while (true) {
                bool doFinal = false;
                {
                    std::unique_lock<std::mutex> lk(ckptBgMutex);
                    // Dorme ate haver algo para salvar ou receber sinal de parada
                    ckptCv.wait(lk, [this]{ return ckptPending || ckptBgStop; });
                    if (!ckptPending && ckptBgStop) break;  // parada limpa
                    doFinal    = ckptFinal;
                    ckptPending = false;
                }
                // Faz o I/O pesado FORA do lock (nunca segura o mutex durante fsync)
                saveCheckpoint(doFinal);
                if (doFinal) break;
            }
        });
    }

    while (!found.load() && !g_kaInterrupt.load() && isAlive(params, nbGPU)) {

        Timer::SleepMillis(1000);

        double now     = Timer::get_tick();
        double elapsed = now - startTime;

        uint64_t total = 0;
        for (int i = 0; i < nbGPU; i++)
            total += counters[i];

        char sufBuf[32];
        snprintf(sufBuf, sizeof(sufBuf), "%0*" PRIx64,
                 suffixHexLen, (uint64_t)curSuffixLow.load());

        printStatus(elapsed, total, std::string(sufBuf));

        // Gravacao periodica: dispara a thread de fundo (nao bloqueia o display).
        // lastSave avanca imediatamente para nao disparar a cada segundo caso
        // o disco esteja lento (a thread de fundo absorve um save de cada vez).
        if (!ckptFile.empty() && (now - lastSave) >= (double)ckptInterval) {
            {
                std::lock_guard<std::mutex> lk(ckptBgMutex);
                ckptPending = true;
                ckptFinal   = false;
            }
            ckptCv.notify_one();
            lastSave = now;
        }
    }

    printf("\n");

    if (g_kaInterrupt.load()) {
        printf("\n[!] Interrompido (Ctrl+C). Finalizando as GPUs...\n");
        fflush(stdout);
    }

#ifdef WIN64
    WaitForMultipleObjects(nbGPU, hThreads, TRUE, INFINITE);
    for (int i = 0; i < nbGPU; i++) CloseHandle(hThreads[i]);
    delete[] hThreads;
#else
    for (int i = 0; i < nbGPU; i++) pthread_join(threads[i], NULL);
    delete[] threads;
#endif

    // ---- Checkpoint final ----
    if (!ckptFile.empty()) {
        if (found.load()) {
            // Encerra a thread de fundo (nao ha mais nada a salvar)
            {
                std::lock_guard<std::mutex> lk(ckptBgMutex);
                ckptPending = false;
                ckptBgStop  = true;
            }
            ckptCv.notify_one();
            if (ckptThread.joinable()) ckptThread.join();

            printf("[*] Chave encontrada: o checkpoint '%s' nao foi atualizado\n",
                   ckptFile.c_str());
            printf("    e pode ser apagado.\n\n");
        } else {
            // Dispara o save final pela thread de fundo e aguarda a conclusao
            // (queremos ter certeza que o dado chegou ao disco antes de sair)
            {
                std::lock_guard<std::mutex> lk(ckptBgMutex);
                ckptPending = true;
                ckptFinal   = true;
                ckptBgStop  = false;
            }
            ckptCv.notify_one();
            if (ckptThread.joinable()) ckptThread.join();

            if (g_kaInterrupt.load()) {
                printf("\033[1;32m[*] Para continuar de onde parou:\n");
                printf("    ... --checkpoint %s --resume\033[0m\n\n", ckptFile.c_str());
            }
        }
    } else {
        // Sem checkpoint: encerra a thread se por acaso estiver viva
        if (ckptThread.joinable()) {
            {
                std::lock_guard<std::mutex> lk(ckptBgMutex);
                ckptBgStop = true;
            }
            ckptCv.notify_one();
            ckptThread.join();
        }
    }

    if (!found.load() && !g_kaInterrupt.load())
        printf("[!] Chave NAO encontrada no espaco prefixo x sufixo especificado.\n\n");

    delete[] params;
}
