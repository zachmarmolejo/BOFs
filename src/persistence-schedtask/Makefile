# Use real tabs — do NOT replace with spaces!
include ../../include/bof.mk

# Local include path — this BOF still uses its own beacon.h and taskschd.h
INCLUDES += -I .
OUT = taskv2.o

.PHONY: all clean

all: $(OUT)

$(OUT): taskv2.c taskschd.h beacon.h
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $<
	$(OBJCOPY) $(STRIP_SECTIONS) $@

clean:
	rm -f $(OUT)
