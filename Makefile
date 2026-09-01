# Use real tabs.
.PHONY: all clean

all:
	$(MAKE) -C src/persistence-schedtask

clean:
	$(MAKE) -C src/persistence-schedtask clean || rm -f src/persistence-schedtask/*.o
