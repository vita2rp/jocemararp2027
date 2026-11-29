/*
 * KeyAll - Busca por Hash160 exato usando PRODUTO CARTESIANO prefixo x sufixo
 * Baseado na infraestrutura do VanitySearch (Jean Luc PONS)
 *
 * GPUCompute_KeyAll.h
 *
 * ---------------------------------------------------------------------------
 * CONCEITO (identico ao keyall.py)
 * ---------------------------------------------------------------------------
 * A chave privada e montada por concatenacao hexadecimal:
 *
 *     chave = prefixo || sufixo        (ex: "3d94" || "cd64" = 0x3d94cd64)
 *
 * Em aritmetica:  chave = prefixo * D + sufixo,  onde D = 16^(digitos do sufixo)
 *
 * Cada thread da GPU recebe UM sufixo fixo e cruza esse sufixo contra TODOS
 * os prefixos do intervalo:
 *
 *     thread t  ->  sufixo s
 *                   testa (prefixStart + 0)*D + s
 *                         (prefixStart + 1)*D + s
 *                         ...
 *                         (prefixStart + NP-1)*D + s
 *
 * ---------------------------------------------------------------------------
 * COMO ISSO E FEITO RAPIDO NA GPU
 * ---------------------------------------------------------------------------
 * Avancar de um prefixo para o seguinte significa somar D a chave privada,
 * ou seja, somar o ponto D*G a chave publica. Por isso NAO usamos a tabela
 * Gx[]/Gy[] do VanitySearch (que contem 1*G, 2*G, ... 512*G) e sim uma tabela
 * gerada em tempo de execucao:
 *
 *     _Tx[i], _Ty[i] = (i+1) * D * G      para i = 0 .. HSIZE   (512 pontos)
 *     _T2x, _T2y     = GRP_SIZE * D * G   (avanca um grupo inteiro)
 *
 * Com ela, o mesmo truque de inversao modular em lote do VanitySearch
 * (_ModInvGrouped: 1 inversao real para 1024 pontos) continua valendo, so que
 * agora o grupo de 1024 pontos representa 1024 PREFIXOS consecutivos em vez
 * de 1024 chaves consecutivas.
 *
 * Ao terminar todos os prefixos, a thread pula para o proximo sufixo somando
 * _Sx/_Sy = nbThread * G ao seu ponto inicial (uma unica inversao modular).
 *
 * ---------------------------------------------------------------------------
 * IMPORTANTE: endomorphisms e simetria foram REMOVIDOS de proposito.
 * Eles geram chaves fora do conjunto prefixo x sufixo (lambda*k e order-k),
 * que seriam sempre descartadas na verificacao da CPU. Sem eles, cada ponto
 * calculado corresponde a exatamente 1 chave util do espaco de busca, o que
 * aumenta a taxa de chaves UTEIS por segundo.
 * ---------------------------------------------------------------------------
 */

#ifndef GPUCOMPUTE_KEYALL_H
#define GPUCOMPUTE_KEYALL_H

// ---------------------------------------------------------------------------
// Constantes carregadas pelo host
// ---------------------------------------------------------------------------

// Hash160 alvo (5 x uint32 = 160 bits) em constant memory: broadcast gratuito
__device__ __constant__ uint32_t _targetHash[5];

// NP = quantidade de prefixos validos. Offsets >= NP sao descartados,
// pois o ultimo grupo pode passar do fim quando NP nao e multiplo de GRP_SIZE.
__device__ __constant__ uint32_t _nbPrefix;

// Quantidade de grupos de GRP_SIZE prefixos = ceil(NP / GRP_SIZE)
__device__ __constant__ uint32_t _nbGroup;

// Tabela de multiplos do passo D:  _T[i] = (i+1) * D * G,  i = 0 .. HSIZE
// Fica em global memory (nao constant) porque Gx[]/Gy[] do VanitySearch ja
// ocupam ~32 KB dos 64 KB de constant memory. O acesso e uniforme dentro do
// warp, entao a L2 faz broadcast e o custo e baixo.
__device__ uint64_t _Tx[HSIZE + 1][4];
__device__ uint64_t _Ty[HSIZE + 1][4];

// GRP_SIZE * D * G  -> avanca o centro para o proximo grupo de prefixos
__device__ __constant__ uint64_t _T2x[4];
__device__ __constant__ uint64_t _T2y[4];

// nbThread * G  -> avanca a thread para o proximo sufixo
__device__ __constant__ uint64_t _Sx[4];
__device__ __constant__ uint64_t _Sy[4];

// Quantos "sub-blocos" de sufixo cada lancamento de kernel processa
// internamente antes de devolver o controle ao host. 1 = comportamento
// classico (um sub-bloco por kernel). Valores maiores mantem a GPU em
// GERACAO CONTINUA (o loop fica dentro do kernel, sem para-e-vai host<->GPU),
// que e a tecnica usada no buscador de referencia. O prefixOff reportado no
// resultado ganha o campo do sub-bloco para a CPU reconstruir a chave.
__device__ __constant__ uint32_t _blocksPerLaunch;

// ---------------------------------------------------------------------------
// CheckHashExact
// Compara os 160 bits calculados contra o alvo. Se bater, grava
// (threadId, offset do prefixo, modo) no buffer de saida de forma atomica.
//
// prefixOff = indice do prefixo relativo a prefixStart (0 .. NP-1)
// A CPU reconstroi:  chave = baseKey[thId] + prefixOff * D
// ---------------------------------------------------------------------------
__device__ __noinline__ void CheckHashExact(
    uint32_t *h,
    uint32_t  prefixOff,
    uint32_t  subBlock,
    bool      mode,
    uint32_t  maxFound,
    uint32_t *out)
{
    // Descarta offsets do padding do ultimo grupo
    if (prefixOff >= _nbPrefix) return;

    // Comparacao exata de 160 bits
    if (h[0] != _targetHash[0]) return;
    if (h[1] != _targetHash[1]) return;
    if (h[2] != _targetHash[2]) return;
    if (h[3] != _targetHash[3]) return;
    if (h[4] != _targetHash[4]) return;

    uint32_t tid = (blockIdx.x * blockDim.x) + threadIdx.x;
    uint32_t pos = atomicAdd(out, 1);

    if (pos < maxFound) {
        // Layout do item (8 x uint32 = 32 bytes), out[0] e o contador
        out[pos * 8 + 1] = tid;
        out[pos * 8 + 2] = prefixOff;
        out[pos * 8 + 3] = mode ? 1u : 0u;
        out[pos * 8 + 4] = subBlock;   // qual sub-bloco de sufixo (geracao continua)
        out[pos * 8 + 5] = h[0];
        out[pos * 8 + 6] = h[1];
        out[pos * 8 + 7] = h[2];
        out[pos * 8 + 8] = h[3];
    }
}

// subBlock e capturado da variavel local do kernel (nome fixo: _subBlk)
#define CHECK_EXACT(hh, prefOff) \
    CheckHashExact((uint32_t *)(hh), (uint32_t)(prefOff), _subBlk, true, maxFound, out)

// ---------------------------------------------------------------------------
// ComputeKeysKeyAll
//
// startx/starty : ponto publico do CENTRO do primeiro grupo de prefixos
//                 desta thread, isto e,  (baseKey + (GRP_SIZE/2) * D) * G
//                 onde baseKey = prefixStart * D + sufixo_da_thread
//
// Ao final, o ponto salvo de volta e o centro do primeiro grupo do PROXIMO
// sufixo desta thread (baseKey + nbThread + (GRP_SIZE/2)*D) * G.
// ---------------------------------------------------------------------------
__device__ void ComputeKeysKeyAll(
    uint64_t *__restrict__ startx,
    uint64_t *__restrict__ starty,
    uint32_t  maxFound,
    uint32_t *__restrict__ out)
{
    uint64_t dx[GRP_SIZE / 2 + 1][4];
    uint64_t px[4], py[4], pyn[4];
    uint64_t sx[4], sy[4];
    uint64_t ax[4], ay[4];              // ponto inicial preservado
    uint64_t dy[4], _s[4], _p2[4];
    uint32_t h[5];

    __syncthreads();
    Load256A(sx, startx);
    Load256A(sy, starty);

    // GERACAO CONTINUA: processa _blocksPerLaunch sub-blocos de sufixo sem
    // devolver o controle ao host. Cada iteracao varre TODOS os prefixos para
    // o sufixo corrente e, ao final, avanca para o proximo sufixo (+nbThread*G)
    // exatamente como o kernel classico fazia uma unica vez.
    uint32_t nSub = _blocksPerLaunch ? _blocksPerLaunch : 1;

    for (uint32_t _subBlk = 0; _subBlk < nSub; _subBlk++) {

    // Preserva o ponto de entrada: sera a base do avanco de sufixo no final
    Load256(ax, sx);
    Load256(ay, sy);

    Load256(px, sx);
    Load256(py, sy);

    // =======================================================================
    // Varre todos os prefixos, em grupos de GRP_SIZE
    // =======================================================================
    for (uint32_t j = 0; j < _nbGroup; j++) {

        uint32_t i;

        // ---- 1. Diferencas dx[i] = Tx[i] - sx --------------------------------
        for (i = 0; i < HSIZE; i++)
            ModSub256(dx[i], _Tx[i], sx);
        ModSub256(dx[i],     _Tx[i], sx);   // primeiro ponto do grupo
        ModSub256(dx[i + 1], _T2x,   sx);   // proximo centro de grupo

        // ---- 2. Inversao modular em lote (1 inversao para 1024 pontos) -------
        _ModInvGrouped(dx);

        // ---- 3. Centro do grupo ---------------------------------------------
        Load256(px, sx);
        Load256(py, sy);
        _GetHash160Comp(px, (uint8_t)(py[0] & 1), (uint8_t *)h);
        CHECK_EXACT(h, j * GRP_SIZE + GRP_SIZE / 2);

        ModNeg256(pyn, sy);

        // ---- 4. Centro +/- (i+1)*D ------------------------------------------
        for (i = 0; i < HSIZE; i++) {

            // centro + (i+1)*D
            Load256(px, sx);
            Load256(py, sy);
            ModSub256(dy, _Ty[i], py);
            _ModMult(_s, dy, dx[i]);
            _ModSqr(_p2, _s);
            ModSub256(px, _p2, px);
            ModSub256(px, _Tx[i]);
            ModSub256(py, _Tx[i], px);
            _ModMult(py, _s);
            ModSub256(py, _Ty[i]);
            _GetHash160Comp(px, (uint8_t)(py[0] & 1), (uint8_t *)h);
            CHECK_EXACT(h, j * GRP_SIZE + GRP_SIZE / 2 + (i + 1));

            // centro - (i+1)*D
            Load256(px, sx);
            ModSub256(dy, pyn, _Ty[i]);
            _ModMult(_s, dy, dx[i]);
            _ModSqr(_p2, _s);
            ModSub256(px, _p2, px);
            ModSub256(px, _Tx[i]);
            ModSub256(py, px, _Tx[i]);
            _ModMult(py, _s);
            ModSub256(py, _Ty[i], py);
            _GetHash160Comp(px, (uint8_t)(py[0] & 1), (uint8_t *)h);
            CHECK_EXACT(h, j * GRP_SIZE + GRP_SIZE / 2 - (i + 1));
        }

        // ---- 5. Primeiro ponto do grupo (centro - (HSIZE+1)*D) --------------
        Load256(px, sx);
        Load256(py, sy);
        ModNeg256(dy, _Ty[i]);
        ModSub256(dy, py);
        _ModMult(_s, dy, dx[i]);
        _ModSqr(_p2, _s);
        ModSub256(px, _p2, px);
        ModSub256(px, _Tx[i]);
        ModSub256(py, px, _Tx[i]);
        _ModMult(py, _s);
        ModSub256(py, _Ty[i], py);
        _GetHash160Comp(px, (uint8_t)(py[0] & 1), (uint8_t *)h);
        CHECK_EXACT(h, j * GRP_SIZE + 0);

        i++;

        // ---- 6. Avanca o centro: + GRP_SIZE * D ------------------------------
        Load256(px, sx);
        Load256(py, sy);
        ModSub256(dy, _T2y, py);
        _ModMult(_s, dy, dx[i]);
        _ModSqr(_p2, _s);
        ModSub256(px, _p2, px);
        ModSub256(px, _T2x);
        ModSub256(py, _T2x, px);
        _ModMult(py, _s);
        ModSub256(py, _T2y);

        Load256(sx, px);
        Load256(sy, py);
    }

    // =======================================================================
    // Avanca para o proximo sufixo desta thread: ponto inicial + nbThread*G
    // (uma unica inversao modular). ax/ay guardam o centro do 1o grupo do
    // sufixo corrente; apos o avanco viram o centro do proximo sufixo.
    // =======================================================================
    {
        // _ModInv exige 320 bits (5 limbs), com o limb alto zerado
        uint64_t inv[5];
        ModSub256(inv, _Sx, ax);
        inv[4] = 0;
        _ModInv(inv);

        ModSub256(dy, _Sy, ay);
        _ModMult(_s, dy, inv);
        _ModSqr(_p2, _s);
        ModSub256(px, _p2, ax);
        ModSub256(px, _Sx);          // px = s^2 - ax - Sx
        ModSub256(py, _Sx, px);
        _ModMult(py, _s);
        ModSub256(py, _Sy);          // py = s*(Sx - px) - Sy
    }

    // sx/sy passam a ser o centro do 1o grupo do PROXIMO sufixo desta thread
    Load256(sx, px);
    Load256(sy, py);

    }  // fim do loop de sub-blocos (geracao continua)

    __syncthreads();
    Store256A(startx, px);
    Store256A(starty, py);
}

#undef CHECK_EXACT

#endif // GPUCOMPUTE_KEYALL_H
