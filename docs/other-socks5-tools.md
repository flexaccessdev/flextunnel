# Other SOCKS5 tools

The user guide covers the common clients:
[Use the proxy from your apps](https://flexaccess.dev/flextunnel/proxy). A few
more tools that work with the SOCKS5 listener (`127.0.0.1:1080` in these
examples):

- **`nc` (OpenBSD netcat)**: `nc -X 5 -x 127.0.0.1:1080 host port` dials
  through SOCKS5. For SSH, the built-in `flextunnel client nc` needs neither
  netcat nor a SOCKS port; see
  [`ssh` through the tunnel](https://flexaccess.dev/flextunnel/proxy#ssh).
- **`proxychains-ng`**: wraps programs that have no proxy option of their own
  by hooking libc. Point it at `127.0.0.1:1080`. It can miss statically linked
  or Go binaries, where a `socat` port forward is more reliable. (Not tested
  here.)
- **Package managers and language toolchains** (`pip`, `npm`, `cargo`, `apt`)
  generally honor the `ALL_PROXY` / `https_proxy` environment variables. `apt`
  understands `socks5h://` directly; for the others, if the SOCKS path needs an
  extra plugin, the HTTP proxy is the simpler route. (Not tested here; consult
  each tool's proxy docs.)
