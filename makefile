CXX = g++
CXXFLAGS = -Wall -Wextra -std=c++17 -O2

# Include directories
INCLUDES = -I./database -I./xdp

# Libraries
LIBS = -lpq -lbpf -lelf -lxdp

# Source files
SRCS = \
    main.cpp \
    xdp/xdp_loader.cpp \
    database/DatabaseManager.cpp

# Output binary
TARGET = idps

all: $(TARGET)

$(TARGET): $(SRCS)
	$(CXX) $(CXXFLAGS) $(INCLUDES) $(SRCS) -o $(TARGET) $(LIBS)

clean:
	rm -f $(TARGET)
	rm -f *.o
