#pragma once
#include <stddef.h>
#include <stdarg.h>
int printf_(const char *fmt, ...);
int snprintf(char *buf, size_t n, const char *fmt, ...);
int sprintf(char *buf, const char *fmt, ...);
int vsnprintf(char *buf, size_t n, const char *fmt, va_list ap);
#define printf printf_
