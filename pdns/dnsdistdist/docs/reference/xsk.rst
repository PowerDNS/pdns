XSK / AF_XDP functions and objects
==================================

These are all the functions, objects and methods related to :doc:`../advanced/xsk`.

.. function:: newXSK(options)

  .. versionadded:: 1.9.0

  .. versionchanged:: 2.2.0
    The ``xskMapPath`` option is now deprecated, see :func:`setXSKSettings` instead.

  This function creates a new :class:`XskSocket` object, tied to a network interface and queue, to accept ``XSK`` / ``AF_XDP`` packet from the Linux kernel. The returned object can be passed as a parameter to :func:`addLocal` to use XSK for ``UDP`` packets between clients and dnsdist. It can also be passed to ``newServer`` to use XSK for ``UDP`` packets between dnsdist a backend.

  :param table options: A table with key: value pairs with listen options.

  Options:

  * ``frameNums``: int - The number of ``UMEM`` frames to allocate for this socket. More frames mean that a higher number of packets can be processed at the same time. 65535 is a good choice for maximum performance.
  * ``ifName``: str - The name of the network interface this object will be tied to.
  * ``NIC_queue_id``: int - The queue of the network interface this object will be tied to.
  * ``xskMapPath``: str - Deprecated since 2.2.0, see :func:`setXSKSettings` instead. The ``xskMapPath`` option used to take the path of a specific map used to communicate with the kernel space XDP program, usually ``/sys/fs/bpf/dnsdist/xskmap``. It only makes sense to change this if you have several instances of :program:`dnsdist` using ``XSK`` on the same host.

.. function:: setXSKSettings(options)

  .. versionadded:: 2.2.0

  This function sets some options related to the use of XSK/AF_XDP. It should be called before any call to :func:`newXSK`, or the wrong path to BPF maps might be used.

  :param table options: A table with key: value pairs with listen options.

  Options:

  * ``forceGeneric``: bool - Whether the kernel should use the generic ``XDP_SKB`` mode (``true``) rather than automatically determine if the hardware or driver support ``AF_XDP`` (``false``, the default). The ``XDP_SKB`` mode is slower but might be useful to work around faulty implementations in hardware or device drivers. Before 2.2.0 the generic ``XDP_SKB`` mode was always used.
  * ``mapPath``: str - The filesystem path of the directory where BPF maps will be pinned to, to allow external ``BPF`` tools to communicate with :program:`dnsdist`. Default is ``/sys/fs/bpf/dnsdist``. It only makes sense to change this if you have several instances of :program:`dnsdist` using ``XSK`` on the same host.


.. class:: XskSocket

  .. versionadded:: 1.9.0

  Represents a ``XSK`` / ``AF_XDP`` socket tied to a specific network interface and queue. This object can be created via :func:`newXSK` and passed to :func:`addLocal` to use XSK for ``UDP`` packets between clients and dnsdist. It can also be passed to :func:`newServer` to use XSK for ``UDP`` packets between dnsdist a backend.

  .. method:: getMetrics() -> str

    Returns a string containing ``XSK`` / ``AF_XDP`` metrics for this object, as reported by the Linux kernel.
