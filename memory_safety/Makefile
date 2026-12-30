# Memory safety - build the safe and unsafe twins, and the ASan runs.
CC         ?= cc
CFLAGS     ?= -O1 -g -Wall -Wextra -fstack-protector-strong -D_FORTIFY_SOURCE=2
# The ASan build drops _FORTIFY_SOURCE so AddressSanitizer reports the bug
# itself instead of glibc aborting first.
ASAN_FLAGS  = -O1 -g -Wall -Wextra -U_FORTIFY_SOURCE -fstack-protector-strong -fsanitize=address -fno-omit-frame-pointer

PAIRS = overflow:uaf:double_free:int_overflow:overread

.PHONY: all asan clean

all: vuln secure

vuln: vuln.c
	$(CC) $(CFLAGS) -o $@ $<

secure: secure.c
	$(CC) $(CFLAGS) -o $@ $<

# Build every unsafe file and its hardened twin with AddressSanitizer and keep
# the report for each pair as evidence.
asan:
	@$(CC) $(ASAN_FLAGS) -o vuln_asan vuln.c
	@$(CC) $(ASAN_FLAGS) -o secure_asan secure.c
	@echo "== stack buffer overflow: 100 bytes into a 64-byte buffer ==" > asan_output.txt
	@python3 -c "print('A'*100, end='')" > .payload
	-@./vuln_asan "$$(cat .payload)" >> asan_output.txt 2>&1
	@echo "" >> asan_output.txt
	@echo "== hardened twin: the same 100 bytes ==" >> asan_output.txt
	-@./secure_asan "$$(cat .payload)" >> asan_output.txt 2>&1; echo "exit status of hardened build: $$?" >> asan_output.txt
	@rm -f .payload
	@echo "wrote asan_output.txt"
	@$(CC) $(ASAN_FLAGS) -o uaf_asan uaf.c
	@$(CC) $(ASAN_FLAGS) -o uaf_secure_asan uaf_secure.c
	@echo "== use-after-free: a freed record is read again ==" > asan_uaf.txt
	-@./uaf_asan >> asan_uaf.txt 2>&1
	@echo "" >> asan_uaf.txt
	@echo "== hardened twin: the pointer is NULL after the free ==" >> asan_uaf.txt
	-@./uaf_secure_asan >> asan_uaf.txt 2>&1; echo "exit status of hardened build: $$?" >> asan_uaf.txt
	@echo "wrote asan_uaf.txt"
	@$(CC) $(ASAN_FLAGS) -o double_free_asan double_free.c
	@$(CC) $(ASAN_FLAGS) -o double_free_secure_asan double_free_secure.c
	@echo "== double free: the same block released twice ==" > asan_double_free.txt
	-@./double_free_asan >> asan_double_free.txt 2>&1
	@echo "" >> asan_double_free.txt
	@echo "== hardened twin: the release helper clears the pointer ==" >> asan_double_free.txt
	-@./double_free_secure_asan >> asan_double_free.txt 2>&1; echo "exit status of hardened build: $$?" >> asan_double_free.txt
	@echo "wrote asan_double_free.txt"
	@$(CC) $(ASAN_FLAGS) -o int_overflow_asan int_overflow.c
	@$(CC) $(ASAN_FLAGS) -o int_overflow_secure_asan int_overflow_secure.c
	@echo "== integer overflow: rows*4 wraps in a 32-bit int, then the loop writes ==" > asan_int_overflow.txt
	-@./int_overflow_asan 1073741825 >> asan_int_overflow.txt 2>&1
	@echo "" >> asan_int_overflow.txt
	@echo "== hardened twin: range check and size_t arithmetic ==" >> asan_int_overflow.txt
	-@./int_overflow_secure_asan 1073741825 >> asan_int_overflow.txt 2>&1; echo "exit status of hardened build: $$?" >> asan_int_overflow.txt
	@echo "wrote asan_int_overflow.txt"
	@$(CC) $(ASAN_FLAGS) -o overread_asan overread.c
	@$(CC) $(ASAN_FLAGS) -o overread_secure_asan overread_secure.c
	@echo "== memory over-read: an 8-byte token with no terminator printed as a string ==" > asan_overread.txt
	-@./overread_asan >> asan_overread.txt 2>&1
	@echo "" >> asan_overread.txt
	@echo "== hardened twin: the terminator is part of the buffer ==" >> asan_overread.txt
	-@./overread_secure_asan >> asan_overread.txt 2>&1; echo "exit status of hardened build: $$?" >> asan_overread.txt
	@echo "wrote asan_overread.txt"

clean:
	rm -f vuln secure vuln_asan secure_asan uaf_asan uaf_secure_asan double_free_asan double_free_secure_asan int_overflow_asan int_overflow_secure_asan overread_asan overread_secure_asan asan_*.txt .payload
