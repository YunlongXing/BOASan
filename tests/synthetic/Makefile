CC ?= gcc
STRIP ?= strip
CFLAGS ?= -O0 -g -Wall -Wextra -fno-pie -no-pie -fno-omit-frame-pointer -fno-strict-aliasing
PYTHON ?= python3
PYTHONPATH := ../..:$(PYTHONPATH)

PROGRAMS := intra_object_1 intra_object_2 no_bug_1
STRIPPED := $(addsuffix .stripped,$(PROGRAMS))
REPORT_DIR := out

.PHONY: all clean analyze show-reports

all: $(PROGRAMS) $(STRIPPED)

%: %.c
	$(CC) $(CFLAGS) -o $@ $<

%.stripped: %
	cp $< $@
	$(STRIP) $@

analyze: all
	mkdir -p $(REPORT_DIR)
	for bin in $(PROGRAMS) $(STRIPPED); do \
	  safe=$$(printf '%s' "$$bin" | tr '.' '_'); \
	  echo "== BOASan analyze $$bin =="; \
	  PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m boasan.cli analyze "$$bin" --out "$(REPORT_DIR)/$${safe}"; \
	done
	$(MAKE) show-reports

show-reports:
	@echo
	@echo "Generated BOASan JSON/Markdown reports:"
	@find $(REPORT_DIR) -type f \( -name '*.json' -o -name '*.md' \) | sort

clean:
	rm -rf $(PROGRAMS) $(STRIPPED) $(REPORT_DIR) *.o *.dSYM
