#!/bin/sh
for arg in "$@"; do
 case "$arg" in -l*|-L*|-shared|-static)
  exec "@TOOLCHAIN@/bin/aarch64-openwrt-linux-musl-gcc" -Os -pipe -mcpu=cortex-a53 -mmusl -I@TOOLCHAIN@/usr/include -I@TOOLCHAIN@/include/fortify -I@TOOLCHAIN@/include -L@TOOLCHAIN@/usr/lib -L@TOOLCHAIN@/lib ${STAGING_DIR:+-idirafter "$STAGING_DIR/usr/include" -L "$STAGING_DIR/usr/lib" -Wl,-rpath-link,"$STAGING_DIR/usr/lib"} "$@" ;;
 esac
done
exec "@TOOLCHAIN@/bin/aarch64-openwrt-linux-musl-gcc" -Os -pipe -mcpu=cortex-a53 -mmusl -I@TOOLCHAIN@/usr/include -I@TOOLCHAIN@/include/fortify -I@TOOLCHAIN@/include -L@TOOLCHAIN@/usr/lib -L@TOOLCHAIN@/lib ${STAGING_DIR:+-idirafter "$STAGING_DIR/usr/include"} "$@"
