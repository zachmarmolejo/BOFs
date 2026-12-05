# bof.mk — Shared Makefile fragment for Beacon Object Files
# ----------------------------------------------------------
# Include from an individual BOF's Makefile:
#
#   include ../../include/bof.mk
#
# Then use $(CC), $(CFLAGS), $(INCLUDES), $(OBJCOPY), $(STRIP_SECTIONS).
# Override BOF_ROOT if the BOF is not at the standard src/<name>/ depth.

BOF_ROOT ?= ../..

CC       = x86_64-w64-mingw32-gcc
OBJCOPY  = objcopy
CFLAGS   = -O2 -c -Wall -Wextra -ffreestanding -fno-builtin \
           -fno-tree-loop-distribute-patterns \
           -fno-asynchronous-unwind-tables -fno-unwind-tables \
           -fno-exceptions -fno-stack-protector
STRIP_SECTIONS = --remove-section .pdata --remove-section .xdata --remove-section .eh_frame
INCLUDES = -I $(BOF_ROOT)/include
