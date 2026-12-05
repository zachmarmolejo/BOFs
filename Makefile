# Use real tabs.
.PHONY: all clean

all:
	$(MAKE) -C src/persistence-schedtask
	$(MAKE) -C src/persistence-schedtask-remove
	$(MAKE) -C src/persistence-runkey
	$(MAKE) -C src/persistence-verifierdll

clean:
	$(MAKE) -C src/persistence-schedtask clean || rm -f src/persistence-schedtask/*.o
	$(MAKE) -C src/persistence-schedtask-remove clean || rm -f src/persistence-schedtask-remove/*.o
	$(MAKE) -C src/persistence-runkey clean || rm -f src/persistence-runkey/*.o
	$(MAKE) -C src/persistence-verifierdll clean || rm -f src/persistence-verifierdll/*.o
