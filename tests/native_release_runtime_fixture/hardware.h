#pragma once

#include <intrin.h>

// real release code runs in user mode with only these privileged reads replaced
unsigned __int64 FixtureReadCr3();
unsigned __int64 FixtureReadCr4();
#define __readcr3 FixtureReadCr3
#define __readcr4 FixtureReadCr4
