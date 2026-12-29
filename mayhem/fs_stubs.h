#pragma once
#include <stddef.h>
#include <stdint.h>
#include <kernel/vfs.h>

extern uint8_t *image;
extern size_t image_size;
extern vnode_t backing_node;
extern vfsops_t *fs_vfsops; // what the driver passed to vfs_register()
extern int fs_budget;

void fs_stubs_setup(const uint8_t *data, size_t size);
void fs_stubs_teardown(void);
void fs_free_all(void);
int fs_node_read(vnode_t *n, void *buf, size_t size, uintmax_t off, size_t *rc);
void fs_visit(vnode_t *node, int depth);
void fs_write_probe(vnode_t *root);

// I/O budget: past FS_IO_LIMIT device accesses in one input every access fails with EIO, so a
// cyclic cluster chain (on which the driver would loop forever) ends with an I/O error instead.
#define FS_IO_LIMIT 200000
extern int fs_io_limited; // set by the harnesses that want the budget
int fs_io_exhausted(void);
