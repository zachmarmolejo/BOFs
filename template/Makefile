# Use real tabs — do NOT replace with spaces!
include ../../include/bof.mk

# Change these for your BOF:
SRC = bof_template.c
OUT = bof_template.o

.PHONY: all clean

all: $(OUT)

$(OUT): $(SRC)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $<
	$(OBJCOPY) $(STRIP_SECTIONS) $@

clean:
	rm -f $(OUT)
