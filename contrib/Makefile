all: xsk-bpf-program.cc

clean:
	rm -f xsk-bpf-program.cc xsk-bpf-program.o

xsk-bpf-program.cc: xsk-bpf-program.o
	xxd -i $< $@

xsk-bpf-program.o: xsk-bpf-program-source.c
#	-g (debug information) to get BTF information, which is required for loading with libbpf
	clang -g -O2 -Wall -Wextra -c $< -o $@ -target bpf
