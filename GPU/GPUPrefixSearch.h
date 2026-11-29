/*
 * GPU Prefix Search Header for KeyHunt-Cuda-2
 * Prefix search functionality integrated with KeyHunt architecture
 */

#ifndef GPUPREFIXSEARCHH
#define GPUPREFIXSEARCHH

#include <cuda_runtime.h>
#include <stdint.h>

// Prefix search constants
#define PREFIX_LEN 4
#define SUFFIX_LEN 14
#define KEY_HEX_LEN 64

// BigInt256 structure for 256-bit integers
struct BigInt256 {
    unsigned long long data[4];
    
    __device__ __host__ BigInt256() {
        data[0] = data[1] = data[2] = data[3] = 0;
    }
    
    __device__ __host__ BigInt256& operator=(const BigInt256& other) {
        for (int i = 0; i < 4; i++) data[i] = other.data[i];
        return *this;
    }
    
    __device__ bool operator<(const BigInt256& other) const;
    __device__ void to_hex_string(char* hex_str) const;
};

// Host function declaration
bool launch_prefix_search(
    const char* target_hash,
    unsigned long long prefix_start,
    unsigned long long prefix_end,
    unsigned long long suffix_start,
    unsigned long long suffix_end,
    int gpuId,
    int threads_per_block,
    int blocks_per_grid
);

// Kernel declarations
__global__ void prefix_search_kernel(
    const char* target_hash,
    unsigned long long prefix_start,
    unsigned long long prefix_end,
    unsigned long long suffix_start,
    unsigned long long suffix_end,
    unsigned long long* iterations,
    bool* found,
    BigInt256* found_key,
    int phase
);

#endif // GPUPREFIXSEARCHH
