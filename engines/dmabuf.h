#ifndef FIO_DMABUF_H
#define FIO_DMABUF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct thread_data;
struct fio_dmabuf_ops;

/*
 * Memory for the IO buffers of a job, provided by a dmabuf exporter.
 */
struct fio_dmabuf {
	const struct fio_dmabuf_ops *ops;
	int gpu_id;	/* device to allocate from, set by the IO engine */
	int fd;		/* dmabuf fd to register with the IO engine */
	uint64_t offset; /* where the memory starts within the dmabuf */
	void *ptr;	/* CPU buffer that fio fills and verifies */
	size_t size;
	void *priv;	/* exporter private data */
};

struct fio_dmabuf_ops {
	const char *name;

	/*
	 * Allocate at least size bytes and set up fd, ptr and size. Returns
	 * 0 on success. On failure the exporter must not leave anything
	 * behind, ->free() is not called.
	 */
	int (*alloc)(struct thread_data *td, struct fio_dmabuf *b, size_t size);
	void (*free)(struct fio_dmabuf *b);

	/*
	 * Set if ptr is not a mapping of the dmabuf memory but a host shadow
	 * of it. Copies len bytes at offset bytes into the allocation from
	 * the host buffer to the device memory, or the other way around.
	 */
	int (*sync)(struct fio_dmabuf *b, size_t offset, size_t len,
		    bool to_device);
};

extern const struct fio_dmabuf_ops fio_rocm_dmabuf_ops;

#endif
