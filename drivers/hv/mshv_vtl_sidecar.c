// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) 2024, Microsoft Corporation.
 *
 */
#include <linux/platform_device.h>
#include <linux/miscdevice.h>
#include <linux/poll.h>
#include <linux/mod_devicetable.h>
#include <linux/mm.h>
#include <uapi/linux/mshv.h>
#include <asm/apic.h>
#include <asm/irq_vectors.h>
#include <asm/irq.h>
#include <asm/smp.h>

#include "mshv.h"

struct sidecar_control {
	u32 index;
	u32 base_cpu;
	u32 cpu_count;
	u32 request_vector;
	u32 response_cpu;
	u32 response_vector;
	u32 needs_attention;
	u8 reserved[36];
	u8 cpu_status[4032];
};

#define CPU_STATUS_REMOVED 0
#define CPU_STATUS_IDLE 1
#define CPU_STATUS_RUN 2
#define CPU_STATUS_STOP 3
#define CPU_STATUS_REMOVE 4

static_assert(sizeof(struct sidecar_control) == 4096);

static LIST_HEAD(sidecar_dev_list);
static DECLARE_RWSEM(sidecar_kexec_sem);
static bool sidecar_kexec_prepared;

struct sidecar_dev {
	struct device *dev;
	struct sidecar_control *control;
	struct wait_queue_head wait;
	struct resource *shmem_pages;
	u32 base_cpu;
	u32 cpu_count;
	u32 index;
	u32 per_cpu_shmem;
	u8 *vp_state;
	u32 needs_vp_scan;
	u32 num_vps_stopped;
	struct mutex scan_mutex;
	struct miscdevice misc;
	struct list_head list;
};

DEFINE_PER_CPU(struct sidecar_dev *, sidecar_interrupt_dev);

#define VP_STATE_AVAIL 0
#define VP_STATE_SYNC 1
#define VP_STATE_ASYNC 2
#define VP_STATE_ASYNC_STOPPING 3
#define VP_STATE_ASYNC_STOPPED 4
/* Claimed for an async run, but the AP has not been handed the command yet. */
#define VP_STATE_ASYNC_STARTING 5
#define VP_STATE_REMOVED 0xff

static void mshv_vtl_sidecar_isr(void)
{
	struct sidecar_dev *dev;

	dev = this_cpu_read(sidecar_interrupt_dev);
	if (!dev)
		return;
	if (!READ_ONCE(dev->control->needs_attention))
		return;
	WRITE_ONCE(dev->needs_vp_scan, 1);
	xchg(&dev->control->needs_attention, 0);
	wake_up_poll(&dev->wait, EPOLLIN);
}

static void sidecar_signal(struct sidecar_dev *dev, u32 cpu)
{
	if (dev->control->request_vector) {
		preempt_disable();
		__apic_send_IPI(cpu, dev->control->request_vector);
		preempt_enable();
	}
}

static int sidecar_claim(struct sidecar_dev *dev, u32 cpu, u8 state)
{
	u8 last;

	if (cpu < dev->base_cpu || cpu - dev->base_cpu >= dev->cpu_count)
		return -EINVAL;

	last = cmpxchg(&dev->vp_state[cpu - dev->base_cpu], VP_STATE_AVAIL, state);
	if (last == VP_STATE_AVAIL)
		return 0;
	else if (last == VP_STATE_REMOVED)
		return -ENOENT;
	else
		return -EBUSY;
}

static struct sidecar_dev *sidecar_dev_for_cpu(unsigned int cpu)
{
	struct sidecar_dev *dev;

	/*
	 * This list is only added to during probe, which, as this is a platform
	 * device, should only be called during boot. So, we should not expect any
	 * concurrent modifications to the list and do not require synchronization
	 * here.
	 */
	list_for_each_entry(dev, &sidecar_dev_list, list) {
		if (cpu >= dev->base_cpu && cpu - dev->base_cpu < dev->cpu_count)
			return dev;
	}

	return NULL;
}

static int sidecar_remove(unsigned int cpu)
{
	struct sidecar_dev *dev;
	u8 *slot;
	u8 last;
	int ret = 0;
	int cpu_index;

	down_read(&sidecar_kexec_sem);
	if (sidecar_kexec_prepared) {
		ret = -ESHUTDOWN;
		goto out;
	}

	dev = sidecar_dev_for_cpu(cpu);
	if (!dev)
		goto out;

	cpu_index = cpu - dev->base_cpu;

	ret = sidecar_claim(dev, cpu, VP_STATE_REMOVED);
	if (ret)
		goto out;

	/*
	 * If the cpu was already online, then skip this bit,
	 * because the AP is already running here.
	 */
	if (cpu_online(cpu)) {
		dev_info(dev->dev, "%d already online", cpu);
		goto out;
	}

	dev_info(dev->dev, "cpu %d: removing from sidecar", cpu);
	slot = &dev->control->cpu_status[cpu_index];
	last = cmpxchg(slot, CPU_STATUS_IDLE, CPU_STATUS_REMOVE);
	WARN(last != CPU_STATUS_IDLE, "unexpected cpu status %d", last);

	sidecar_signal(dev, cpu);
	wait_event(dev->wait, READ_ONCE(*slot) == CPU_STATUS_REMOVED);
	dev_info(dev->dev, "cpu %d: remove complete", cpu);
	last = READ_ONCE(dev->vp_state[cpu_index]);
	WARN(last != VP_STATE_REMOVED, "unexpected vp state %d", last);

out:
	up_read(&sidecar_kexec_sem);
	return ret;

}

/* Returns the number of VPs with a completion waiting to be reported. */
static u32 sidecar_scan_vps_locked(struct sidecar_dev *dev)
{
	bool stopped = false;
	u32 count;
	u32 i;
	u8 *slot;
	u8 state;

	lockdep_assert_held(&dev->scan_mutex);

	if (!READ_ONCE(dev->needs_vp_scan))
		return dev->num_vps_stopped;
	xchg(&dev->needs_vp_scan, 0);

	count = dev->cpu_count;
	for (i = 0; i < count; i++) {
		/*
		 * Load vp_state first: ASYNC is published only after
		 * cpu_status is RUN, so a later IDLE is a real completion.
		 */
		state = smp_load_acquire(&dev->vp_state[i]);
		if (state != VP_STATE_ASYNC_STOPPING && state != VP_STATE_ASYNC)
			continue;
		slot = &dev->control->cpu_status[i];
		if (READ_ONCE(*slot) != CPU_STATUS_IDLE)
			continue;

		WRITE_ONCE(dev->vp_state[i], VP_STATE_ASYNC_STOPPED);
		WRITE_ONCE(dev->num_vps_stopped, dev->num_vps_stopped + 1);
		stopped = true;
	}

	/*
	 * The scan consumed needs_vp_scan, so a reader woken by the attention
	 * that set it may already have found both it and the count clear.
	 */
	if (stopped)
		wake_up_poll(&dev->wait, EPOLLIN);

	return dev->num_vps_stopped;
}

static int sidecar_scan_next_stopped(struct sidecar_dev *dev)
{
	u32 count;
	u32 i;
	int ret = -1;

	mutex_lock(&dev->scan_mutex);
	if (!sidecar_scan_vps_locked(dev))
		goto out;

	count = dev->cpu_count;
	for (i = 0; i < count; i++) {
		if (READ_ONCE(dev->vp_state[i]) != VP_STATE_ASYNC_STOPPED)
			continue;

		WRITE_ONCE(dev->vp_state[i], VP_STATE_AVAIL);
		WRITE_ONCE(dev->num_vps_stopped, dev->num_vps_stopped - 1);
		ret = dev->base_cpu + i;
		break;
	}

out:
	mutex_unlock(&dev->scan_mutex);
	return ret;
}

static __poll_t sidecar_poll(struct file *filp, poll_table *wait)
{
	struct sidecar_dev *dev;
	__poll_t mask = 0;

	dev = filp->private_data;
	poll_wait(filp, &dev->wait, wait);

	mutex_lock(&dev->scan_mutex);
	if (sidecar_scan_vps_locked(dev))
		mask |= EPOLLIN | EPOLLRDNORM;
	mutex_unlock(&dev->scan_mutex);

	return mask;
}

static void sidecar_start(struct sidecar_dev *dev, u32 cpu)
{
	u8 *slot;
	u8 last;

	slot = &dev->control->cpu_status[cpu - dev->base_cpu];
	last = cmpxchg(slot, CPU_STATUS_IDLE, CPU_STATUS_RUN);
	WARN(last != CPU_STATUS_IDLE, "unexpected cpu status %d", last);

	sidecar_signal(dev, cpu);
}

static int sidecar_ioctl_run(struct sidecar_dev *dev, u32 cpu)
{
	u8 *slot;
	u8 status;
	int ret = 0;
	u32 cpu_index;

	sidecar_start(dev, cpu);

	/* Wait for the request to complete. */
	cpu_index = cpu - dev->base_cpu;
	slot = &dev->control->cpu_status[cpu_index];
	if (!wait_event_interruptible(dev->wait, READ_ONCE(*slot) == CPU_STATUS_IDLE))
		goto release;

	/* Cancel the request. */
	while ((status = READ_ONCE(*slot)) != CPU_STATUS_IDLE) {
		switch (status) {
		case CPU_STATUS_STOP:
			wait_event(dev->wait, READ_ONCE(*slot) != status);
			break;
		case CPU_STATUS_RUN:
			cmpxchg(slot, status, CPU_STATUS_STOP);
			break;
		default:
			WARN(1, "unexpected cpu status %d", status);
			ret = -EIO;
			goto release;
		}
	}

release:
	WRITE_ONCE(dev->vp_state[cpu_index], VP_STATE_AVAIL);
	return ret;
}

static int sidecar_ioctl_start(struct sidecar_dev *dev, u32 cpu)
{
	u32 cpu_index = cpu - dev->base_cpu;
	int ret;

	/* The scan ignores this state, hiding the claim/start window from it. */
	ret = sidecar_claim(dev, cpu, VP_STATE_ASYNC_STARTING);
	if (ret)
		return ret;

	sidecar_start(dev, cpu);

	/* Fully ordered: publishes the start and orders the load below. */
	xchg(&dev->vp_state[cpu_index], VP_STATE_ASYNC);

	/*
	 * The AP may have completed while the state was ASYNC_STARTING; a scan
	 * in that window skipped it and consumed its attention.
	 */
	if (READ_ONCE(dev->control->cpu_status[cpu_index]) != CPU_STATUS_RUN) {
		WRITE_ONCE(dev->needs_vp_scan, 1);
		wake_up_poll(&dev->wait, EPOLLIN);
	}

	return 0;
}

static int sidecar_ioctl_stop(struct sidecar_dev *dev, u32 cpu)
{
	u32 cpu_index;
	u8 status;
	u8 state;
	u8 *slot;

	if (cpu < dev->base_cpu || cpu - dev->base_cpu >= dev->control->cpu_count)
		return -EINVAL;

	cpu_index = cpu - dev->base_cpu;
	state = cmpxchg(&dev->vp_state[cpu_index], VP_STATE_ASYNC, VP_STATE_ASYNC_STOPPING);
	switch (state) {
	case VP_STATE_AVAIL:
	case VP_STATE_SYNC:
	case VP_STATE_ASYNC_STARTING:
	case VP_STATE_REMOVED:
		return -EINVAL;
	case VP_STATE_ASYNC:
		break;
	case VP_STATE_ASYNC_STOPPED:
	case VP_STATE_ASYNC_STOPPING:
		return 0;
	default:
		WARN(1, "unexpected vp state %d", state);
		return -EIO;
	}

	slot = &dev->control->cpu_status[cpu_index];
	status = READ_ONCE(*slot);
	if (status == CPU_STATUS_RUN) {
		status = cmpxchg(slot, CPU_STATUS_RUN, CPU_STATUS_STOP);
		if (status == CPU_STATUS_RUN) {
			sidecar_signal(dev, cpu);
			return 0;
		}
	}

	if (status != CPU_STATUS_IDLE) {
		WARN(1, "unexpected cpu status %d", status);
		return -EIO;
	}
	return 0;
}

static int sidecar_ioctl_info(struct sidecar_dev *dev, unsigned long arg)
{
	struct mshv_vtl_sidecar_info info = {
		.cpu_count = dev->cpu_count,
		.base_cpu = dev->base_cpu,
		.per_cpu_shmem = dev->per_cpu_shmem,
	};

	if (copy_to_user((void __user *)arg, &info, sizeof(info)))
		return -EFAULT;

	return 0;
}

static int sidecar_prepare_kexec(void)
{
	struct sidecar_dev *dev;
	u32 i;
	int ret = 0;

	down_write(&sidecar_kexec_sem);
	if (sidecar_kexec_prepared)
		goto out;

	list_for_each_entry(dev, &sidecar_dev_list, list) {
		u32 stopped;

		/*
		 * A completed synchronous run leaves needs_vp_scan set until a
		 * reader scans. Scan here so that only real work blocks kexec:
		 * a VP still running, or an async completion that the reader
		 * has not consumed yet.
		 */
		mutex_lock(&dev->scan_mutex);
		stopped = sidecar_scan_vps_locked(dev);
		mutex_unlock(&dev->scan_mutex);

		if (stopped || READ_ONCE(dev->needs_vp_scan) ||
		    READ_ONCE(dev->control->needs_attention)) {
			ret = -EBUSY;
			goto out;
		}

		for (i = 0; i < dev->cpu_count; i++) {
			u8 state = READ_ONCE(dev->vp_state[i]);
			u8 status = READ_ONCE(dev->control->cpu_status[i]);

			if (state == VP_STATE_REMOVED) {
				if (status != CPU_STATUS_REMOVED) {
					ret = -EBUSY;
					goto out;
				}
			} else if (state != VP_STATE_AVAIL || status != CPU_STATUS_IDLE) {
				ret = -EBUSY;
				goto out;
			}
		}
	}

	list_for_each_entry(dev, &sidecar_dev_list, list)
		WRITE_ONCE(dev->control->response_vector, 0);
	WRITE_ONCE(x86_kexec_preserve_offline_cpus, true);
	sidecar_kexec_prepared = true;
out:
	up_write(&sidecar_kexec_sem);
	return ret;
}

static void sidecar_cancel_kexec(void)
{
	struct sidecar_dev *dev;

	down_write(&sidecar_kexec_sem);
	list_for_each_entry(dev, &sidecar_dev_list, list) {
		/* Make response routing visible before sidecar operations resume. */
		smp_store_release(&dev->control->response_vector,
				  X86_PLATFORM_IPI_VECTOR);
	}
	WRITE_ONCE(x86_kexec_preserve_offline_cpus, false);
	sidecar_kexec_prepared = false;
	up_write(&sidecar_kexec_sem);
}

static long sidecar_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
	struct sidecar_dev *dev;
	long ret;

	dev = filp->private_data;
	switch (cmd) {
	case MSHV_VTL_SIDECAR_PREPARE_KEXEC:
		return sidecar_prepare_kexec();
	case MSHV_VTL_SIDECAR_CANCEL_KEXEC:
		sidecar_cancel_kexec();
		return 0;
	case MSHV_VTL_SIDECAR_INFO:
		return sidecar_ioctl_info(dev, arg);
	}

	down_read(&sidecar_kexec_sem);
	if (sidecar_kexec_prepared) {
		ret = -ESHUTDOWN;
		goto out;
	}

	switch (cmd) {
	case MSHV_VTL_SIDECAR_START:
		ret = sidecar_ioctl_start(dev, arg);
		break;
	case MSHV_VTL_SIDECAR_STOP:
		ret = sidecar_ioctl_stop(dev, arg);
		break;
	case MSHV_VTL_SIDECAR_RUN:
		ret = sidecar_claim(dev, arg, VP_STATE_SYNC);
		up_read(&sidecar_kexec_sem);
		if (ret)
			return ret;
		return sidecar_ioctl_run(dev, arg);
	default:
		ret = -ENOTTY;
		break;
	}

out:
	up_read(&sidecar_kexec_sem);
	return ret;
}

static ssize_t sidecar_read(struct file *filp, char __user *buf, size_t count, loff_t *pos)
{
	struct sidecar_dev  *dev;
	u32 cpu;
	int ret;

	dev = filp->private_data;
	if (count < sizeof(u32))
		return -EINVAL;

	for (;;) {
		ret = sidecar_scan_next_stopped(dev);
		if (ret >= 0) {
			cpu = ret;
			break;
		}

		if (filp->f_flags & O_NONBLOCK)
			return -EAGAIN;

		ret = wait_event_interruptible(dev->wait,
			READ_ONCE(dev->num_vps_stopped) > 0 || READ_ONCE(dev->needs_vp_scan));
		if (ret)
			return ret;
	}

	if (put_user(cpu, (u32 __user *)buf))
		return -EFAULT;

	return sizeof(u32);
}

static int sidecar_open(struct inode *inode, struct file *filp)
{
	filp->private_data = container_of(filp->private_data, struct sidecar_dev, misc);
	return 0;
}

static int sidecar_mmap(struct file *filp, struct vm_area_struct *vma)
{
	struct sidecar_dev *dev;
	unsigned long size = vma->vm_end - vma->vm_start;

	dev = filp->private_data;
	if (size != resource_size(dev->shmem_pages) || vma->vm_pgoff != 0)
		return -EINVAL;

	return io_remap_pfn_range(vma, vma->vm_start,
		dev->shmem_pages->start >> PAGE_SHIFT,
		size, vma->vm_page_prot);
}

static const struct file_operations sidecar_file_ops = {
	.owner          = THIS_MODULE,
	.open		= sidecar_open,
	.read           = sidecar_read,
	.poll           = sidecar_poll,
	.mmap           = sidecar_mmap,
	.unlocked_ioctl = sidecar_ioctl,
};

static struct miscdevice sidecar_misc = {
	.fops = &sidecar_file_ops,
	.mode = 0600,
	.minor = MISC_DYNAMIC_MINOR,
};

static int sidecar_probe(struct platform_device *pdev)
{
	int ret;
	u32 i;
	resource_size_t total_shmem_size;
	struct sidecar_dev *dev;
	char name[64];
	static bool global_init;

	if (!global_init) {
		/*
		 * Use the platform IPI callback for IPIs from sidecar; this vector
		 * won't be used by anything else in a VTL2 environment.
		 *
		 * We can't use the hypervisor callback vector because it may be
		 * configured to use auto EOI, and there is no interface to send
		 * auto-EOI IPIs.
		 */
		if (x86_platform_ipi_callback) {
			pr_err("x86_platform_ipi_callback already set\n");
			return -EBUSY;
		}

		ret = cpuhp_setup_state(CPUHP_BP_PREPARE_DYN, "mshv_vtl_sidecar:remove_for_hotplug",
				sidecar_remove, NULL);
		if (ret < 0)
			return ret;

		x86_platform_ipi_callback = mshv_vtl_sidecar_isr;
		global_init = true;
	}

	dev = devm_kzalloc(&pdev->dev, sizeof(*dev), GFP_KERNEL);
	if (!dev)
		return -ENOMEM;

	dev->dev = &pdev->dev;
	platform_set_drvdata(pdev, dev);
	dev->control = devm_platform_ioremap_resource_byname(pdev, "ctrl");
	if (IS_ERR(dev->control))
		return PTR_ERR(dev->control);

	init_waitqueue_head(&dev->wait);
	mutex_init(&dev->scan_mutex);
	dev->base_cpu = READ_ONCE(dev->control->base_cpu);
	dev->cpu_count = READ_ONCE(dev->control->cpu_count);
	if (!dev->cpu_count || dev->base_cpu >= nr_cpu_ids ||
	    dev->cpu_count > ARRAY_SIZE(dev->control->cpu_status) ||
	    dev->cpu_count > nr_cpu_ids - dev->base_cpu)
		return -EINVAL;
	if (!READ_ONCE(dev->control->request_vector))
		return -EINVAL;
	if (per_cpu(sidecar_interrupt_dev, dev->base_cpu)) {
		dev_err(&pdev->dev, "sidecar already registered for cpu %d", dev->base_cpu);
		return -EBUSY;
	}

	dev->index = READ_ONCE(dev->control->index);
	dev->vp_state = devm_kzalloc(&pdev->dev, dev->cpu_count, GFP_KERNEL);
	if (!dev->vp_state)
		return -ENOMEM;
	for (i = 0; i < dev->cpu_count; i++) {
		u32 cpu = dev->base_cpu + i;
		u8 status = READ_ONCE(dev->control->cpu_status[i]);

		if (status == CPU_STATUS_REMOVED && cpu_online(cpu)) {
			dev->vp_state[i] = VP_STATE_REMOVED;
		} else if (status != CPU_STATUS_IDLE || cpu_online(cpu)) {
			dev_err(&pdev->dev,
				"cpu %u ownership mismatch: status %u online %u\n",
				cpu, status, cpu_online(cpu));
			return -EBUSY;
		}
	}

	dev->shmem_pages = platform_get_resource_byname(pdev, IORESOURCE_MEM, "shmem");
	if (!dev->shmem_pages)
		return -EINVAL;

	total_shmem_size = resource_size(dev->shmem_pages);
	dev->per_cpu_shmem = total_shmem_size / dev->cpu_count;
	if (dev->per_cpu_shmem * dev->cpu_count != total_shmem_size ||
		dev->per_cpu_shmem == 0 ||
		dev->per_cpu_shmem % PAGE_SIZE != 0) {

		dev_err(&pdev->dev, "invalid state size (%#llx) for cpu count (%u)", total_shmem_size, dev->cpu_count);
		return -EINVAL;
	}

	if (!cpu_online(dev->base_cpu)) {
		dev_info(&pdev->dev, "onlining cpu %d to control sidecar node %d", dev->base_cpu, dev->index);
		ret = add_cpu(dev->base_cpu);
		if (ret) {
			dev_err(&pdev->dev, "failed to online cpu %d: %pe", dev->base_cpu, ERR_PTR(ret));
			return ret;
		}
	}

	WRITE_ONCE(dev->needs_vp_scan, 0);
	WRITE_ONCE(dev->num_vps_stopped, 0);
	WRITE_ONCE(dev->control->needs_attention, 0);
	WRITE_ONCE(dev->control->response_cpu,
		   per_cpu(x86_cpu_to_apicid, dev->base_cpu));
	per_cpu(sidecar_interrupt_dev, dev->base_cpu) = dev;
	/* Publish the response vector only after the ISR state is installed. */
	smp_store_release(&dev->control->response_vector,
			  X86_PLATFORM_IPI_VECTOR);

	dev->misc = sidecar_misc;
	snprintf(name, sizeof(name), "mshv_vtl_sidecar%u", dev->index);
	dev->misc.name = devm_kstrdup_const(&pdev->dev, name, GFP_KERNEL);

	ret = misc_register(&dev->misc);
	if (ret)
		return ret;

	list_add(&dev->list, &sidecar_dev_list);
	return 0;
}

static const struct of_device_id sidecar_match[] = {
	{ .compatible = "microsoft,openhcl-sidecar" },
	{ },
};

static struct platform_driver mshv_vtl_sidecar = {
	.probe = sidecar_probe,
	.driver = {
		.name = "mshv_vtl_sidecar",
		.of_match_table = sidecar_match,
	},
};

int __init mshv_vtl_sidecar_init(void)
{
	return platform_driver_register(&mshv_vtl_sidecar);
}

void mshv_vtl_sidecar_exit(void)
{
	platform_driver_unregister(&mshv_vtl_sidecar);
}
