// User-mode entry: the same self-test source, run on the development machine.  This is the
// executable evidence for ACString's behaviour; the driver build reuses the identical
// headers and test translation unit.
#include "ac_selftest.h"

#include <cstdio>

int main()
{
	const int failed = ac::test::run_all();
	std::printf("[ACString] exit failed=%d\n", failed);
	return failed == 0 ? 0 : 1;
}
