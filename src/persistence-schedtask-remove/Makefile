# Use real tabs — do NOT replace with spaces!
CC=x86_64-w64-mingw32-gcc
OBJCOPY=objcopy
CFLAGS=-O2 -c -Wall -Wextra -ffreestanding -fno-builtin -fno-tree-loop-distribute-patterns -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-exceptions -fno-stack-protector
INCLUDES=-I .
OUT=schedtask_remove.o

.PHONY: all clean

all: $(OUT)

$(OUT): schedtask_remove.c taskschd_del.h beacon.h
	$(CC) $(CFLAGS) -o $@ $< $(INCLUDES)
	$(OBJCOPY) --remove-section .pdata --remove-section .xdata --remove-section .eh_frame $@

clean:
	rm -f $(OUT)
