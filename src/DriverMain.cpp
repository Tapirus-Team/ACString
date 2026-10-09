// Kernel-mode entry.  Musa.Runtime supplies DriverEntry (CRT initialisation, static
// constructors) and calls DriverMain, so this file must not define DriverEntry.
#include "ac/ACString.h"
#include "ac_selftest.h"

EXTERN_C NTSTATUS DriverMain(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
	UNREFERENCED_PARAMETER(RegistryPath);

	DriverObject->DriverUnload = [](PDRIVER_OBJECT obj) {
		UNREFERENCED_PARAMETER(obj);
		AC_LOG("[ACString] unload\n");
	};

	// Runs at PASSIVE_LEVEL, on the thread the loader used: the whole self-test has to fit that
	// thread's 24 KB stack even in a Debug build.  A single function holding every case does
	// not - measured at 145 cases that frame was 23,744 bytes, and every batch since has only
	// made the list longer - the first pool allocation inside a case crossed the guard page (bugcheck 0x7F,
	// arg1 8, double fault), which is why the case list lives in small noinline groups; see the
	// note in ac_selftest.cpp.
	const int failed = ac::test::run_all();

	AC_LOG("[ACString] driver self-test done, failed=%d\n", failed);

	// The verdict is also the load status, so a caller that cannot read the debug output -
	// `sc start`, or any automated run - still gets a machine-readable answer.
	return failed == 0 ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}
