# Embedded node entry points

The application provides a library target as well as its existing binary.
The binary delegates to `remote_control::run_cli()`.

Consumers can depend on the package with `default-features = false` and use
`Node`, `NodeOptions::headless(key_path)`, `Node::start`, and `Node::stop`.
Read-only `id`, `bound_sockets`, and `is_closed` methods expose endpoint state.

The options constructor disables LAN discovery and display management. Relay
policy is still loaded from settings.txt beside the device key. Embedders must
choose their own data directory and configure relay policy explicitly.

Node::start does not register the application's local IPC listener or system
exit handlers. The returned node must be stopped explicitly before its Tokio
runtime is dropped. This initial facade retains application modules and some
process-wide state. It is not a fully isolated multi-instance runtime API.

The CLI headless runner still uses the application's process-wide shutdown
notifications. Embedders should use start/stop for instance lifecycle control.
