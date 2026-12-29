#pragma once
#include <stdint.h>
#include <stddef.h>
#define LIMINE_EXECUTABLE_FILE_REQUEST_ID 1
#define LIMINE_MODULE_REQUEST_ID 2
struct limine_file { void *address; uint64_t size; char *path; char *string; };
struct limine_executable_file_response { struct limine_file *executable_file; };
struct limine_executable_file_request { uint64_t id; uint64_t revision; struct limine_executable_file_response *response; };
struct limine_module_response { uint64_t module_count; struct limine_file **modules; };
struct limine_module_request { uint64_t id; uint64_t revision; struct limine_module_response *response; };
