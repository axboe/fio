#ifndef FIO_DMABUF_H
#define FIO_DMABUF_H

#include <stddef.h>

struct thread_data;
struct fio_dmabuf_ops;

/*
 * Memory for the IO buffers of a job, provided by a dmabuf exporter.
 */
struct fio_dmabuf {
	const struct fio_dmabuf_ops *ops;
	int fd;		/* dmabuf fd to register with the IO engine */
	void *ptr;	/* CPU mapping that fio fills and verifies */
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
};

#endif
