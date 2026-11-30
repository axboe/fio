/*
 * License: GPLv2, see COPYING.
 *
 * dmabuf exporter for AMD GPU memory.
 *
 * Allocates device memory with HIP and exports it as a dmabuf with ROCr, so
 * that an IO engine can have a storage device DMA directly to/from the GPU.
 *
 * Device memory is not CPU addressable in general, so the buffer that fio
 * fills and verifies is a host shadow of the same size. The IO engine has to
 * call ->sync() to copy between the two when the contents matter.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include <hip/hip_runtime.h>
#include <hsa/hsa.h>
#include <hsa/hsa_ext_amd.h>

#include "../fio.h"
#include "dmabuf.h"

struct rocm_dmabuf_data {
	void *dev_mem;
};

static int rocm_check_hip(hipError_t res, const char *fn)
{
	if (res == hipSuccess)
		return 0;

	log_err("fio: dmabuf=rocm: %s failed: err=%d:%s\n", fn, res,
		hipGetErrorName(res));
	return -1;
}

static int rocm_check_hsa(hsa_status_t status, const char *fn)
{
	const char *str = NULL;

	if (status == HSA_STATUS_SUCCESS)
		return 0;

	hsa_status_string(status, &str);
	log_err("fio: dmabuf=rocm: %s failed: err=0x%x:%s\n", fn, status,
		str ? str : "unknown");
	return -1;
}

static int fio_rocm_dmabuf_alloc(struct thread_data *td, struct fio_dmabuf *b,
				 size_t size)
{
	struct rocm_dmabuf_data *rd;
	uint64_t offset = 0;
	void *shadow;
	int fd = -1;

	size = (size + page_mask) & ~page_mask;

	rd = calloc(1, sizeof(*rd));
	if (!rd)
		return -1;

	shadow = mmap(NULL, size, PROT_READ | PROT_WRITE,
		      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (shadow == MAP_FAILED) {
		log_err("fio: dmabuf=rocm: failed to allocate %llu bytes of "
			"host memory: %s\n", (unsigned long long) size,
			strerror(errno));
		free(rd);
		return -1;
	}

	if (rocm_check_hip(hipInit(0), "hipInit") ||
	    rocm_check_hip(hipSetDevice(b->gpu_id), "hipSetDevice") ||
	    rocm_check_hip(hipMalloc(&rd->dev_mem, size), "hipMalloc"))
		goto err;

	if (rocm_check_hsa(hsa_amd_portable_export_dmabuf(rd->dev_mem, size,
							  &fd, &offset),
			   "hsa_amd_portable_export_dmabuf"))
		goto err_free;

	/*
	 * The dmabuf may cover more than our allocation. IO buffers are
	 * page aligned within the allocation and have to remain so within
	 * the dmabuf.
	 */
	if (offset & page_mask) {
		log_err("fio: dmabuf=rocm: GPU memory is at offset %llu in "
			"the dmabuf, which is not page aligned\n",
			(unsigned long long) offset);
		hsa_amd_portable_close_dmabuf(fd);
		goto err_free;
	}

	b->priv = rd;
	b->fd = fd;
	b->offset = offset;
	b->ptr = shadow;
	b->size = size;
	dprint(FD_MEM, "rocm dmabuf gpu=%d fd=%d offset=%llu size=%llu "
	       "dev=%p host=%p\n", b->gpu_id, fd, (unsigned long long) offset,
	       (unsigned long long) size, rd->dev_mem, shadow);
	return 0;
err_free:
	hipFree(rd->dev_mem);
err:
	munmap(shadow, size);
	free(rd);
	return -1;
}

static void fio_rocm_dmabuf_free(struct fio_dmabuf *b)
{
	struct rocm_dmabuf_data *rd = b->priv;

	rocm_check_hsa(hsa_amd_portable_close_dmabuf(b->fd),
		       "hsa_amd_portable_close_dmabuf");
	rocm_check_hip(hipFree(rd->dev_mem), "hipFree");
	munmap(b->ptr, b->size);
	free(rd);
}

static int fio_rocm_dmabuf_sync(struct fio_dmabuf *b, size_t offset,
				size_t len, bool to_device)
{
	struct rocm_dmabuf_data *rd = b->priv;
	void *dev = (char *) rd->dev_mem + offset;
	void *host = (char *) b->ptr + offset;

	if (to_device)
		return rocm_check_hip(hipMemcpy(dev, host, len,
						hipMemcpyHostToDevice),
				      "hipMemcpy");

	return rocm_check_hip(hipMemcpy(host, dev, len, hipMemcpyDeviceToHost),
			      "hipMemcpy");
}

const struct fio_dmabuf_ops fio_rocm_dmabuf_ops = {
	.name	= "rocm",
	.alloc	= fio_rocm_dmabuf_alloc,
	.free	= fio_rocm_dmabuf_free,
	.sync	= fio_rocm_dmabuf_sync,
};
