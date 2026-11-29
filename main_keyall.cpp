/*
 * KeyAll - Busca por Hash160 exato usando PRODUTO CARTESIANO prefixo x sufixo
 * main_keyall.cpp
 *
 * A chave privada e montada por concatenacao hexadecimal:
 *
 *     chave = prefixo || sufixo
 *
 * Cada sufixo e cruzado contra TODOS os prefixos do intervalo.
 *
 * Modo explicito (recomendado):
 *   KeyAll --hash <h> --prefix 3000:3fff --suffix 4 --gpu
 *
 * Modo automatico (deriva prefixo/sufixo do range, metade/metade):
 *   KeyAll --hash <h> --start 20000000 --end 3fffffff --gpu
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
#include "SECP256k1.h"
#include "Int.h"
#include "Base58.h"
#include "hash/sha256.h"

#include <stdio.h>
#include <string.h>
#include <string>
#include <vector>
#include <stdexcept>

#ifdef _WIN32
  #include <windows.h>
#endif

#define KEYALL_VERSION "2.0"

// -----------------------------------------------------------------------------------------
static void printUsage() {
    printf("KeyAll v" KEYALL_VERSION " - Busca chave privada Bitcoin por Hash160 exato (GPU)\n");
    printf("Estrategia: PRODUTO CARTESIANO  chave = prefixo || sufixo\n\n");
    printf("Uso (modo explicito):\n");
    printf("  KeyAll --hash <hex40> --prefix <ini>:<fim> --suffix <n> --gpu\n\n");
    printf("Uso (modo automatico - divide o range ao meio):\n");
    printf("  KeyAll --hash <hex40> --start <hex> --end <hex> --gpu\n\n");
    printf("Argumentos:\n");
    printf("  --hash   <hex40>      Hash160 alvo (40 hex = 20 bytes)\n");
    printf("  --addr   <endereco>   Alternativa a --hash: deriva o hash160 do endereco\n");
    printf("                        P2PKH (valida o checksum, evita hash errado)\n");
    printf("  --prefix <ini>:<fim>  Intervalo de prefixos em hex (ex: 3000:3fff)\n");
    printf("  --suffix <n>          Quantidade de digitos hex do sufixo (ex: 4 -> 0000..ffff)\n");
    printf("  --start  <hex>        (auto) inicio do range\n");
    printf("  --end    <hex>        (auto) fim do range\n\n");
    printf("Opcoes:\n");
    printf("  --gpu             Ativar GPU (obrigatorio)\n");
    printf("  --gpuId <ids>     GPUs separadas por virgula (default: 0)\n");
    printf("  -g  <gx,gy>       Grid CUDA: blocos,threads (default: auto,128)\n");
    printf("  -m  <n>           Max resultados por kernel (default: 65536)\n");
    printf("  -o  <arquivo>     Arquivo extra de saida\n");
    printf("  -l                Listar GPUs e sair\n");
    printf("  -h                Esta ajuda\n\n");
    printf("Checkpoint (UM ARQUIVO POR RANGE, salvo automaticamente):\n");
    printf("  O nome sai do alvo + prefixos + sufixo, ex:\n");
    printf("     keyall_95a156cd_8000-ffff_s6.json\n");
    printf("  Trocar de range nao sobrescreve o progresso do range anterior:\n");
    printf("  range novo = arquivo novo = comeca do zero.\n");
    printf("  --resume          Retoma o range atual de onde parou\n");
    printf("  --checkpoint <f>  Forca um nome de arquivo especifico\n");
    printf("\nModo de varredura:\n");
    printf("  --random | -r     Varre os sufixos em ordem ALEATORIA, sem repeticao\n");
    printf("                    (cobre o mesmo espaco do sequencial; nao aumenta a\n");
    printf("                     probabilidade, mas evita vies de posicao inicial)\n");
    printf("  --seed <hex>      Fixa a semente do aleatorio (default: sorteada)\n");
    printf("\nJanela de sufixos (dividir o trabalho entre varios PCs):\n");
    printf("  --suffix-start <hex>  Primeiro sufixo da faixa (default: 000..0)\n");
    printf("  --suffix-end   <hex>  Ultimo sufixo da faixa   (default: fff..f)\n");
    printf("  Ex: dividir sufixos de 14 digitos entre 4 maquinas:\n");
    printf("    PC1: --suffix-start 00000000000000 --suffix-end 3fffffffffffff\n");
    printf("    PC2: --suffix-start 40000000000000 --suffix-end 7fffffffffffff\n");
    printf("    PC3: --suffix-start 80000000000000 --suffix-end bfffffffffffff\n");
    printf("    PC4: --suffix-start c0000000000000 --suffix-end ffffffffffffff\n");
    printf("  --ckpt-interval <s>  Segundos entre gravacoes (default: %d)\n", KA_CKPT_INTERVAL);
    printf("  --no-checkpoint   Desliga o checkpoint\n");
    printf("  --list-ckpt       Lista os checkpoints do diretorio atual e sai\n");
    printf("  Ctrl+C grava o checkpoint final antes de sair.\n\n");
    printf("Exemplos:\n");
    printf("  # Puzzle #30 : prefixos 3000..3fff x sufixos 0000..ffff\n");
    printf("  KeyAll --hash d39c4704664e1deb76c9331e637564c257d68a08 \\\n");
    printf("         --prefix 3000:3fff --suffix 4 --gpu\n\n");
    printf("  # Range de 71 bits : prefixos 4000..4fff x sufixos de 14 digitos\n");
    printf("  KeyAll --hash <hash160> --prefix 4000:4fff --suffix 14 --gpu\n\n");
    printf("  # Modo automatico equivalente ao Puzzle #30\n");
    printf("  KeyAll --hash d39c4704664e1deb76c9331e637564c257d68a08 \\\n");
    printf("         --start 20000000 --end 3fffffff --gpu\n\n");
    printf("  # Retomando uma busca de 71 bits interrompida (mesmo comando + --resume)\n");
    printf("  KeyAll --addr <endereco> --prefix 4000:4fff --suffix 14 --gpu --resume\n\n");
}

static void getInts(const std::string &name, std::vector<int> &out,
                    const std::string &text, char sep)
{
    size_t start = 0, end = 0;
    out.clear();
    try {
        while ((end = text.find(sep, start)) != std::string::npos) {
            out.push_back(std::stoi(text.substr(start, end - start)));
            start = end + 1;
        }
        out.push_back(std::stoi(text.substr(start)));
    } catch (std::invalid_argument &) {
        printf("Argumento invalido para %s, numero esperado\n", name.c_str());
        exit(1);
    }
}

static bool hexToBytes(const std::string &hex, uint8_t *out, int expectedLen) {
    if ((int)hex.size() != expectedLen * 2) return false;
    for (int i = 0; i < expectedLen; i++) {
        unsigned int byte;
        if (sscanf(hex.c_str() + 2*i, "%02x", &byte) != 1) return false;
        out[i] = (uint8_t)byte;
    }
    return true;
}

static bool isValidHex(const std::string &s) {
    if (s.empty()) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') ||
              (c >= 'a' && c <= 'f') ||
              (c >= 'A' && c <= 'F'))) return false;
    }
    return true;
}

// Extrai o Hash160 de um endereco P2PKH base58check, validando o checksum.
// Evita a classe de erro mais comum: informar um hash160 que nao pertence
// ao endereco/range que se quer buscar.
static bool addressToHash160(const std::string &addr, uint8_t *out20) {
    std::vector<unsigned char> dec;
    if (!DecodeBase58(addr, dec))     return false;
    if (dec.size() != 25)             return false;
    if (dec[0] != 0x00)               return false;   // apenas P2PKH mainnet

    uint8_t d1[32], d2[32];
    sha256(dec.data(), 21, d1);
    sha256(d1, 32, d2);
    if (memcmp(d2, dec.data() + 21, 4) != 0) return false;  // checksum invalido

    memcpy(out20, dec.data() + 1, 20);
    return true;
}

static std::string stripHexPrefix(const std::string &in) {
    if (in.size() > 2 && (in.substr(0,2) == "0x" || in.substr(0,2) == "0X"))
        return in.substr(2);
    return in;
}

// -----------------------------------------------------------------------------------------
int main(int argc, char *argv[]) {

#ifdef _WIN32
    // Habilita cores ANSI / VT100 nativas no console do Windows
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut != INVALID_HANDLE_VALUE) {
        DWORD dwMode = 0;
        if (GetConsoleMode(hOut, &dwMode)) {
            SetConsoleMode(hOut, dwMode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }
    }
#endif

    Timer::Init();

    Secp256K1 *secp = new Secp256K1();
    secp->Init();

    if (argc < 2) {
        printUsage();
        return 1;
    }

    std::string   hashHex     = "";
    std::string   addrArg     = "";
    std::string   prefixArg   = "";
    std::string   startHex    = "";
    std::string   endHex      = "";
    std::string   outputFile  = "";
    int           suffixLen   = -1;
    bool          gpuEnable   = false;
    uint32_t      maxFound    = 65536;
    std::vector<int> gpuIds   = {0};
    std::vector<int> gridSize;

    std::string   ckptFile     = "";      // vazio = derivar do range
    bool          ckptExplicit = false;   // usuario passou --checkpoint
    bool          ckptOff      = false;   // --no-checkpoint
    bool          ckptResume   = false;
    int           ckptInterval = KA_CKPT_INTERVAL;

    KA_SCAN_MODE  scanMode     = KA_SCAN_SEQUENTIAL;
    uint64_t      randomSeed   = 0;    // 0 = sortear

    std::string   suffixStartHex = "";  // janela de sufixos (vazio = 0..D-1)
    std::string   suffixEndHex   = "";

    for (int a = 1; a < argc; a++) {

        if (strcmp(argv[a], "-h") == 0 || strcmp(argv[a], "--help") == 0) {
            printUsage();
            return 0;

        } else if (strcmp(argv[a], "-l") == 0) {
            GPUEngineKeyAll::PrintCudaInfo();
            return 0;

        } else if (strcmp(argv[a], "--list-ckpt") == 0) {
            KeyAll::ListCheckpoints(".");
            return 0;

        } else if (strcmp(argv[a], "--hash") == 0) {
            if (++a >= argc) { printf("--hash requer um argumento\n"); return 1; }
            hashHex = stripHexPrefix(std::string(argv[a]));

        } else if (strcmp(argv[a], "--addr") == 0) {
            if (++a >= argc) { printf("--addr requer um endereco\n"); return 1; }
            addrArg = std::string(argv[a]);

        } else if (strcmp(argv[a], "--prefix") == 0) {
            if (++a >= argc) { printf("--prefix requer <ini>:<fim>\n"); return 1; }
            prefixArg = std::string(argv[a]);

        } else if (strcmp(argv[a], "--suffix") == 0) {
            if (++a >= argc) { printf("--suffix requer um numero\n"); return 1; }
            try { suffixLen = std::stoi(std::string(argv[a])); }
            catch (...) { printf("--suffix: numero invalido\n"); return 1; }

        } else if (strcmp(argv[a], "--start") == 0) {
            if (++a >= argc) { printf("--start requer um argumento\n"); return 1; }
            startHex = stripHexPrefix(std::string(argv[a]));

        } else if (strcmp(argv[a], "--end") == 0) {
            if (++a >= argc) { printf("--end requer um argumento\n"); return 1; }
            endHex = stripHexPrefix(std::string(argv[a]));

        } else if (strcmp(argv[a], "--gpu") == 0) {
            gpuEnable = true;

        } else if (strcmp(argv[a], "--gpuId") == 0) {
            if (++a >= argc) { printf("--gpuId requer um argumento\n"); return 1; }
            getInts("gpuId", gpuIds, std::string(argv[a]), ',');

        } else if (strcmp(argv[a], "-g") == 0) {
            if (++a >= argc) { printf("-g requer um argumento (ex: 256,128)\n"); return 1; }
            getInts("gridSize", gridSize, std::string(argv[a]), ',');

        } else if (strcmp(argv[a], "-m") == 0) {
            if (++a >= argc) { printf("-m requer um argumento\n"); return 1; }
            try { maxFound = (uint32_t)std::stoul(std::string(argv[a])); }
            catch (...) { printf("-m: numero invalido\n"); return 1; }

        } else if (strcmp(argv[a], "-o") == 0) {
            if (++a >= argc) { printf("-o requer um argumento\n"); return 1; }
            outputFile = std::string(argv[a]);

        } else if (strcmp(argv[a], "--checkpoint") == 0) {
            if (++a >= argc) { printf("--checkpoint requer um arquivo\n"); return 1; }
            ckptFile     = std::string(argv[a]);
            ckptExplicit = true;

        } else if (strcmp(argv[a], "--no-checkpoint") == 0) {
            ckptOff = true;

        } else if (strcmp(argv[a], "--resume") == 0) {
            ckptResume = true;

        } else if (strcmp(argv[a], "--random") == 0 || strcmp(argv[a], "-r") == 0) {
            scanMode = KA_SCAN_RANDOM;

        } else if (strcmp(argv[a], "--seed") == 0) {
            if (++a >= argc) { printf("--seed requer um valor hex\n"); return 1; }
            randomSeed = strtoull(stripHexPrefix(std::string(argv[a])).c_str(), NULL, 16);

        } else if (strcmp(argv[a], "--suffix-start") == 0) {
            if (++a >= argc) { printf("--suffix-start requer um valor hex\n"); return 1; }
            suffixStartHex = stripHexPrefix(std::string(argv[a]));

        } else if (strcmp(argv[a], "--suffix-end") == 0) {
            if (++a >= argc) { printf("--suffix-end requer um valor hex\n"); return 1; }
            suffixEndHex = stripHexPrefix(std::string(argv[a]));

        } else if (strcmp(argv[a], "--ckpt-interval") == 0) {
            if (++a >= argc) { printf("--ckpt-interval requer segundos\n"); return 1; }
            try { ckptInterval = std::stoi(std::string(argv[a])); }
            catch (...) { printf("--ckpt-interval: numero invalido\n"); return 1; }
            if (ckptInterval < 1) {
                printf("--ckpt-interval deve ser >= 1\n");
                return 1;
            }

        } else {
            printf("Argumento desconhecido: %s\n", argv[a]);
            printf("Use -h para ajuda.\n");
            return 1;
        }
    }

    // ---- Alvo: --addr (endereco) ou --hash (hash160) ----
    uint8_t targetHash[20];

    if (!addrArg.empty()) {
        if (!addressToHash160(addrArg, targetHash)) {
            printf("Erro: endereco invalido em --addr: '%s'\n", addrArg.c_str());
            printf("      Esperado um endereco P2PKH mainnet (comeca com '1') e checksum valido.\n");
            return 1;
        }
        char buf[41];
        for (int i = 0; i < 20; i++) sprintf(buf + 2*i, "%02x", targetHash[i]);
        buf[40] = 0;
        hashHex = std::string(buf);
        printf("\n[*] Endereco %s -> hash160 %s\n", addrArg.c_str(), hashHex.c_str());

    } else {
        if (hashHex.empty()) {
            printf("Erro: informe --hash <hex40> ou --addr <endereco>.\n\n");
            printUsage();
            return 1;
        }
        if (hashHex.size() != 40 || !isValidHex(hashHex)) {
            printf("Erro: --hash deve ter exatamente 40 caracteres hex (20 bytes).\n");
            printf("      Recebido: '%s' (%zu caracteres)\n", hashHex.c_str(), hashHex.size());
            return 1;
        }
        if (!hexToBytes(hashHex, targetHash, 20)) {
            printf("Erro ao converter hash: %s\n", hashHex.c_str());
            return 1;
        }
    }

    if (!gpuEnable) {
        printf("Erro: use --gpu para ativar a GPU. Modo CPU nao implementado.\n");
        return 1;
    }

    // ---- Determina prefixo e sufixo ----
    std::string prefixStartHex, prefixEndHex;

    if (!prefixArg.empty()) {
        // Modo explicito: --prefix ini:fim  --suffix n
        size_t sep = prefixArg.find(':');
        if (sep == std::string::npos) {
            printf("Erro: --prefix deve ter o formato <ini>:<fim>  (ex: 3000:3fff)\n");
            return 1;
        }
        prefixStartHex = stripHexPrefix(prefixArg.substr(0, sep));
        prefixEndHex   = stripHexPrefix(prefixArg.substr(sep + 1));

        if (!isValidHex(prefixStartHex) || !isValidHex(prefixEndHex)) {
            printf("Erro: prefixos devem ser hexadecimais validos.\n");
            return 1;
        }
        if (suffixLen <= 0) {
            printf("Erro: --suffix <n> e obrigatorio quando se usa --prefix.\n");
            printf("      Ex: --prefix 3000:3fff --suffix 4\n");
            return 1;
        }

    } else {
        // Modo automatico: deriva de --start/--end dividindo os digitos ao meio
        if (startHex.empty() || endHex.empty()) {
            printf("Erro: informe --prefix/--suffix ou --start/--end.\n\n");
            printUsage();
            return 1;
        }
        if (!isValidHex(startHex) || !isValidHex(endHex)) {
            printf("Erro: --start e --end devem ser hexadecimais validos.\n");
            return 1;
        }

        size_t L = (startHex.size() > endHex.size()) ? startHex.size() : endHex.size();
        std::string s = std::string(L - startHex.size(), '0') + startHex;
        std::string e = std::string(L - endHex.size(),   '0') + endHex;

        int sl = (suffixLen > 0) ? suffixLen : (int)(L / 2);
        if (sl <= 0 || sl >= (int)L) {
            printf("Erro: nao foi possivel dividir o range (%zu digitos) em prefixo+sufixo.\n", L);
            printf("      Use --prefix e --suffix explicitamente.\n");
            return 1;
        }
        suffixLen      = sl;
        prefixStartHex = s.substr(0, L - sl);
        prefixEndHex   = e.substr(0, L - sl);
    }

    if (suffixLen < 1 || suffixLen > 32) {
        printf("Erro: --suffix deve estar entre 1 e 32.\n");
        return 1;
    }

    // ---- Valida intervalo de prefixos ----
    Int pS, pE;
    pS.SetBase16((char *)prefixStartHex.c_str());
    pE.SetBase16((char *)prefixEndHex.c_str());
    if (pE.IsLower(&pS)) {
        printf("Erro: prefixo inicial (%s) deve ser <= prefixo final (%s).\n",
               prefixStartHex.c_str(), prefixEndHex.c_str());
        return 1;
    }
    Int np(&pE);
    np.Sub(&pS);
    np.AddOne();
    if (np.bits64[1] || np.bits64[2] || np.bits64[3] || (np.bits64[0] >> 32)) {
        printf("Erro: quantidade de prefixos muito grande (max 2^32).\n");
        return 1;
    }
    uint32_t nbPrefix = (uint32_t)np.bits64[0];
    if (nbPrefix == 0) {
        printf("Erro: intervalo de prefixos vazio.\n");
        return 1;
    }

    // ---- Valida janela de sufixos (--suffix-start / --suffix-end) ----
    // Faixa de sufixos para dividir o trabalho entre maquinas. Cada digito hex
    // do sufixo tem 'suffixLen' de largura; o valor nao pode exceder D-1.
    if (!suffixStartHex.empty() || !suffixEndHex.empty()) {
        if (!suffixStartHex.empty() && !isValidHex(suffixStartHex)) {
            printf("Erro: --suffix-start deve ser hexadecimal valido.\n");
            return 1;
        }
        if (!suffixEndHex.empty() && !isValidHex(suffixEndHex)) {
            printf("Erro: --suffix-end deve ser hexadecimal valido.\n");
            return 1;
        }
        if ((int)suffixStartHex.size() > suffixLen ||
            (int)suffixEndHex.size()   > suffixLen) {
            printf("Erro: --suffix-start/--suffix-end nao podem ter mais de %d "
                   "digitos hex (tamanho do sufixo).\n", suffixLen);
            return 1;
        }
        // D = 16^suffixLen ; valida ss <= se <= D-1
        Int D; D.SetInt32(1); D.ShiftL((uint32_t)(4 * suffixLen));
        Int Dm1(&D); Dm1.SubOne();
        Int ss, se;
        ss.SetInt32(0);
        if (!suffixStartHex.empty()) ss.SetBase16((char *)suffixStartHex.c_str());
        if (!suffixEndHex.empty())   se.SetBase16((char *)suffixEndHex.c_str());
        else                          se.Set(&Dm1);

        if (se.IsGreater(&Dm1)) {
            printf("Erro: --suffix-end excede o maximo (%s).\n",
                   std::string(suffixLen, 'f').c_str());
            return 1;
        }
        if (ss.IsGreater(&se)) {
            printf("Erro: --suffix-start deve ser <= --suffix-end.\n");
            return 1;
        }
    }

    // ---- Checkpoint: UM ARQUIVO POR RANGE ----
    // Sem --checkpoint explicito, o nome sai do alvo + intervalo de prefixos +
    // tamanho do sufixo. Assim, mudar de range nao sobrescreve o progresso do
    // range anterior e um range novo comeca do zero.
    if (ckptOff) {
        ckptFile = "";
    } else if (!ckptExplicit) {
        ckptFile = KeyAll::CheckpointName(hashHex, prefixStartHex,
                                          prefixEndHex, suffixLen, scanMode,
                                          suffixStartHex, suffixEndHex);
    }

    // ---- Grid ----
    if (gridSize.empty()) {
        for (int i = 0; i < (int)gpuIds.size(); i++) {
            gridSize.push_back(-1);
            gridSize.push_back(128);
        }
    } else if (gridSize.size() != gpuIds.size() * 2) {
        printf("Erro: -g deve ter 2 valores por GPU (ex: -g 256,128)\n");
        return 1;
    }

    // ---- Resumo ----
    printf("\nKeyAll v" KEYALL_VERSION "  (produto cartesiano prefixo x sufixo)\n");
    printf("Hash160 alvo : %s\n", hashHex.c_str());
    printf("Prefixos     : %s .. %s  (%u)\n",
           prefixStartHex.c_str(), prefixEndHex.c_str(), nbPrefix);
    {
        std::string sLo = suffixStartHex.empty()
                            ? std::string(suffixLen, '0')
                            : std::string(suffixLen - (int)suffixStartHex.size(), '0') + suffixStartHex;
        std::string sHi = suffixEndHex.empty()
                            ? std::string(suffixLen, 'f')
                            : std::string(suffixLen - (int)suffixEndHex.size(), '0') + suffixEndHex;
        bool win = !suffixStartHex.empty() || !suffixEndHex.empty();
        printf("Sufixos      : %s .. %s  (%d digitos hex)%s\n",
               sLo.c_str(), sHi.c_str(), suffixLen,
               win ? "  [JANELA]" : "");
    }
    printf("Chave        : %s%s  (%zu digitos hex)\n",
           std::string(prefixStartHex.size(), 'P').c_str(),
           std::string(suffixLen, 'S').c_str(),
           prefixStartHex.size() + (size_t)suffixLen);
    printf("GPUs         : ");
    for (int i = 0; i < (int)gpuIds.size(); i++)
        printf("%d%s", gpuIds[i], (i+1 < (int)gpuIds.size()) ? "," : "");
    printf("  |  maxFound: %u\n", maxFound);
    if (!outputFile.empty())
        printf("Output extra : %s\n", outputFile.c_str());
    if (ckptFile.empty())
        printf("Checkpoint   : desabilitado\n");
    else {
        printf("Checkpoint   : %s  (%ds)%s", ckptFile.c_str(), ckptInterval,
               ckptResume ? "  --resume" : "");
        if (KeyAll::CheckpointFileExists(ckptFile)) {
#ifdef _WIN32
            HANDLE hConsole = GetStdHandle(STD_OUTPUT_HANDLE);
            SetConsoleTextAttribute(hConsole, FOREGROUND_GREEN | FOREGROUND_INTENSITY);
            printf("  [EXISTENTE - RETOMANDO DE ONDE PAROU]\n");
            SetConsoleTextAttribute(hConsole, FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE);
#else
            printf("  \033[1;32m[EXISTENTE - RETOMANDO DE ONDE PAROU]\033[0m\n");
#endif
        } else {
            printf("\n");
        }
    }

    if (nbPrefix < 1024) {
        printf("\n[AVISO] Menos de 1024 prefixos: a GPU processa em grupos de 1024,\n");
        printf("        entao parte do trabalho sera descartada (resultado continua correto).\n");
    }

    // ---- Busca ----
    printf("Modo scan    : %s\n",
           (scanMode == KA_SCAN_RANDOM) ? "ALEATORIO (blocos embaralhados, sem repeticao)"
                                        : "sequencial");

    KeyAll *ka = new KeyAll(secp, targetHash,
                            prefixStartHex, prefixEndHex, suffixLen,
                            outputFile, maxFound,
                            ckptFile, ckptResume, ckptInterval,
                            scanMode, randomSeed,
                            suffixStartHex, suffixEndHex);
    ka->Search(gpuIds, gridSize);

    delete ka;
    delete secp;
    return 0;
}
