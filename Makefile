# Use real tabs.

# Automatically discover every src/<name>/ that contains a Makefile.
# cdp-enable is excluded because it requires upstream C sources that
# are not committed (see src/cdp-enable/README.md).
EXCLUDE_DIRS := src/cdp-enable
BOF_DIRS     := $(filter-out $(EXCLUDE_DIRS), $(patsubst %/Makefile,%,$(wildcard src/*/Makefile)))

.PHONY: all clean $(BOF_DIRS)

all: $(BOF_DIRS)

$(BOF_DIRS):
	$(MAKE) -C $@

clean:
	@for d in $(BOF_DIRS); do $(MAKE) -C $$d clean || true; done
