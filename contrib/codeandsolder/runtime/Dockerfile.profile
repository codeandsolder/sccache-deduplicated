# Resolve only concrete packages from the trusted base distribution's signed
# repositories. Publish the exact image and inventory, never re-resolve on clients.
ARG BASE=local/sccache-runtime-base:build-required
FROM ${BASE} AS convert
# Conversion runs only for explicitly declared foreign source archives.
# Never install foreign packages or the conversion utilities in the runtime.
COPY request /tmp/runtime-request
RUN --mount=type=bind,source=debs,target=/tmp/runtime-debs,readonly set -eu; \
    mkdir /converted; \
    if awk 'NF == 4 { found=1 } END { exit !found }' /tmp/runtime-request; then \
        apt-get update -o APT::Update::Error-Mode=any; \
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends dpkg-cross=2.6.23; \
        mkdir /tmp/cross; cd /tmp/cross; \
        while read -r package digest url conversion; do \
            test -n "$conversion" || continue; \
            architecture="${conversion#cross:}"; \
            test "$conversion" = "cross:$architecture"; \
            archive="/tmp/runtime-debs/$package.deb"; \
            printf '%s  %s\n' "${digest#sha256:}" "$archive" | sha256sum -c -; \
            test "$(dpkg-deb -f "$archive" Architecture)" = "$architecture"; \
            test "$package" = "$(dpkg-deb -f "$archive" Package)-$architecture-cross"; \
            dpkg-cross --build --arch "$architecture" --convert-anyway --convert-multiarch "$archive"; \
            set -- "${package}"_*_all.deb; \
            test "$#" -eq 1; \
            test "$(dpkg-deb -f "$1" Package)" = "$package"; \
            test "$(dpkg-deb -f "$1" Architecture)" = all; \
            test "$(dpkg-deb -f "$1" Version)" = "$(dpkg-deb -f "$archive" Version)"; \
            mv "$1" "/converted/$package.deb"; \
        done < /tmp/runtime-request; \
    fi
FROM ${BASE}
ARG BASE_ID
ARG REQUEST_DIGEST
LABEL org.codeandsolder.sccache-runtime.profile-base="${BASE_ID}"
LABEL org.codeandsolder.sccache-runtime.profile-request="${REQUEST_DIGEST}"
COPY request /usr/share/sccache-runtime/profile-request.txt
RUN --mount=type=bind,source=debs,target=/tmp/runtime-debs,readonly --mount=type=bind,from=convert,source=/converted,target=/tmp/converted,readonly set -eu; \
    inventory() { dpkg-query -W -f='${db:Status-Status}\t${binary:Package}=${Version}\n' | awk '$1 == "installed" {print $2}' | LC_ALL=C sort; }; \
    inventory > /tmp/runtime-base-packages; \
    cut -d= -f1 /tmp/runtime-base-packages | xargs apt-mark hold >/dev/null; \
    set --; \
    while read -r package digest url conversion; do \
        if test -n "$digest"; then \
            archive="/tmp/runtime-debs/$package.deb"; \
            printf '%s  %s\n' "${digest#sha256:}" "$archive" | sha256sum -c -; \
            if test -n "$conversion"; then archive="/tmp/converted/$package.deb"; fi; \
            test "$(dpkg-deb -f "$archive" Package)" = "$package"; \
            set -- "$@" "$archive"; \
        else set -- "$@" "$package"; fi; \
    done < /usr/share/sccache-runtime/profile-request.txt; \
    test "$#" -gt 0; \
    apt-get update -o APT::Update::Error-Mode=any; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --no-remove -- "$@"; \
    while read -r package digest url conversion; do \
        test "$(dpkg-query -W -f='${db:Status-Status}' -- "$package")" = installed; \
        if test -n "$digest"; then \
            test "$(dpkg-query -W -f='${Version}' -- "$package")" = "$(dpkg-deb -f "/tmp/runtime-debs/$package.deb" Version)"; \
        fi; \
    done < /usr/share/sccache-runtime/profile-request.txt; \
    inventory > /usr/share/sccache-runtime/packages.txt; \
    LC_ALL=C comm -23 /tmp/runtime-base-packages /usr/share/sccache-runtime/packages.txt > /usr/share/sccache-runtime/profile-replaced-packages.txt; \
    LC_ALL=C comm -13 /tmp/runtime-base-packages /usr/share/sccache-runtime/packages.txt > /usr/share/sccache-runtime/profile-packages.txt; \
    test ! -s /usr/share/sccache-runtime/profile-replaced-packages.txt; \
    cut -d= -f1 /tmp/runtime-base-packages | LC_ALL=C sort > /tmp/runtime-base-names; \
    cut -d= -f1 /usr/share/sccache-runtime/packages.txt | LC_ALL=C sort > /tmp/runtime-current-names; \
    test -z "$(LC_ALL=C comm -23 /tmp/runtime-base-names /tmp/runtime-current-names)"; \
    rm -f /tmp/runtime-base-packages /tmp/runtime-base-names /tmp/runtime-current-names; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*
