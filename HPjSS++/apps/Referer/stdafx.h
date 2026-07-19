#ifndef STDAFX_H
#define STDAFX_H

/**
 * Include file for precompiled headers
 */
#ifdef _MSC_VER
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0501

// For Cygwin
#define Win32_Winsock

// Avoid MS min and max macro's, use std::min and max instead
// #define NOMINMAX

#include <windows.h>
#include <assert.h>

#include <crtdbg.h>

#endif	// #ifdef _MSC_VER

#include "../../src/MyTrace.h"

#endif
