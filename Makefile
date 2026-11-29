# =============================================================================
# KeyAll - Makefile Linux (Colab / Kaggle / Vast.ai / RunPod)
# =============================================================================
CCAP ?= 75

CXX  := g++
NVCC := nvcc

SRC_ROOT  := .
SELF_ROOT := .

CXXFLAGS := -std=c++17 -O3 -Wall -Wno-unused-result \
            -I. -I$(SELF_ROOT) -I$(SRC_ROOT) -I/usr/local/cuda/include \
            -DWITHGPU -mssse3

NVCCFLAGS := -std=c++17 -O3 -I. -I$(SELF_ROOT) -I$(SRC_ROOT) -DWITHGPU \
             -D_FORCE_INLINES -D_GLIBCXX_USE_CXX11_ABI=0 -Xcompiler -D_FORTIFY_SOURCE=0 \
             --ptxas-options=-v \
             -gencode arch=compute_$(CCAP),code=sm_$(CCAP)

LDFLAGS := -L/usr/local/cuda/lib64 -lpthread -lcuda -lcudart

SRCS_BASE := \
    $(SRC_ROOT)/Int.cpp \
    $(SRC_ROOT)/IntGroup.cpp \
    $(SRC_ROOT)/IntMod.cpp \
    $(SRC_ROOT)/Point.cpp \
    $(SRC_ROOT)/SECP256K1.cpp \
    $(SRC_ROOT)/Base58.cpp \
    $(SRC_ROOT)/Bech32.cpp \
    $(SRC_ROOT)/Random.cpp \
    $(SRC_ROOT)/Timer.cpp \
    $(SRC_ROOT)/hash/ripemd160.cpp \
    $(SRC_ROOT)/hash/sha256.cpp \
    $(SRC_ROOT)/hash/sha512.cpp \
    $(SRC_ROOT)/hash/ripemd160_sse.cpp \
    $(SRC_ROOT)/hash/sha256_sse.cpp

OBJS_BASE := $(SRCS_BASE:.cpp=.o)

SRCS_KEYALL := main_keyall.cpp KeyAll.cpp
OBJS_KEYALL := $(SRCS_KEYALL:.cpp=.o)

CUDA_SRC := GPU/GPUEngine_KeyAll.cu
CUDA_OBJ := GPU/GPUEngine_KeyAll.o

TARGET := KeyAll

all: $(TARGET)

$(CUDA_OBJ): $(CUDA_SRC) GPU/GPUEngine_KeyAll.h GPU/GPUCompute_KeyAll.h
	@echo "[NVCC] $<"
	$(NVCC) $(NVCCFLAGS) -c $< -o $@

$(SRC_ROOT)/%.o: $(SRC_ROOT)/%.cpp
	@echo "[CXX] $<"
	$(CXX) $(CXXFLAGS) -c $< -o $@

%.o: %.cpp
	@echo "[CXX] $<"
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(TARGET): $(CUDA_OBJ) $(OBJS_BASE) $(OBJS_KEYALL)
	@echo "[LINK] $@"
	$(CXX) $^ -o $@ $(LDFLAGS)
	@echo ""
	@echo "==> Sucesso: ./$(TARGET)"

clean:
	rm -f $(TARGET) $(CUDA_OBJ) $(OBJS_BASE) $(OBJS_KEYALL)
