#ifndef STDAFX_H
#define STDAFX_H

/**
 * Include file for precompiled headers
 */

#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0501

// For Cygwin
#define Win32_Winsock

// Avoid MS min and max macro's, use std::min and max instead
// #define NOMINMAX

#include <windows.h>
#include <winsock2.h>
#include <iostream>
#include <assert.h>
#include <time.h>		// used for rand()

#include <crtdbg.h>
//#include "MyTrace.h"

#endif
