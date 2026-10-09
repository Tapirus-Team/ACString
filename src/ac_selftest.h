// Shared self-test contract: the same translation unit is compiled into both the WDM
// driver and the user-mode console executable.
//
// The log format records the case *number* and *name* only.  Stringifying the checked
// expression (like a classic assert macro does) would embed its literals in the binary in
// the clear - exactly what this library exists to prevent.  Case names therefore travel
// through ACSTR() as well.
#pragma once

#include "ac/ACString.h"

namespace ac::test {

// Prints one verdict line, returns `ok`.
bool check(int id, const ACString& name, bool ok);

// Prints a SKIP line for cases that depend on the machine's code page.
void skip(int id, const ACString& name);

// Runs every case; returns the number of failures (0 means all passed).
int run_all();

} // namespace ac::test

#define AC_CASE(id, name, expr) ::ac::test::check((id), ACSTR(name), (expr))
