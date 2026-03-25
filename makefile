CXX = g++
CC = clang

# Detect architecture for include paths (e.g., x86_64)
ARCH_Machine := $(shell uname -m)
# Detect architecture for BPF MACRO (maps x86_64 -> x86, aarch64 -> arm64)
ARCH_BPF := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/' | sed 's/ppc64le/powerpc/')

CXXFLAGS = -Wall -Wextra -std=c++17 -O2

# 1. Added -I/usr/include/$(ARCH_Machine)-linux-gnu to find asm/types.h
# 2. Changed -D__TARGET_ARCH_x86 to -D__TARGET_ARCH_$(ARCH_BPF) for portability
BPF_CFLAGS = -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH_BPF) -D__x86_64__\
             -I/usr/include/$(ARCH_Machine)-linux-gnu

INCLUDES = -I./database -I./xdp -I./detection -I./alerts
LIBS = -lbpf -lelf -lpq -lcurl

XDP_SRC = xdp/src/xdp_sniffer.c
XDP_OBJ = xdp/src/xdp_sniffer.o

SRCS = \
    main.cpp \
    xdp/src/xdp_loader.cpp \
    database/DatabaseManager.cpp \
    detection/SignatureEngine.cpp \
    detection/DetectionUtils.cpp \
    detection/ArpDetector.cpp \
    detection/DnsDetector.cpp \
    detection/DhcpDetector.cpp \
    detection/DoSDetector.cpp \
    detection/IpDetector.cpp \
    detection/EvilTwinDetector.cpp \
    alerts/AlertManager.cpp

TARGET = idps

all: $(XDP_OBJ) $(TARGET)

$(XDP_OBJ): $(XDP_SRC)
	$(CC) $(BPF_CFLAGS) -c $< -o $@

$(TARGET): $(SRCS)
	$(CXX) $(CXXFLAGS) $(INCLUDES) $(SRCS) -o $@ $(LIBS)

clean:
	rm -f $(TARGET)
	rm -f $(XDP_OBJ)
