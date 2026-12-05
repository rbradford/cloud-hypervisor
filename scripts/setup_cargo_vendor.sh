#!/usr/bin/env bash
#
# Copyright © 2025 Meta Platforms, Inc.
#
# SPDX-License-Identifier: Apache-2.0

set -e
CARGO_HOME=$(mktemp -d)
export CARGO_HOME
export CARGO_NET_OFFLINE=true
cp -- "${CH_CARGO_VENDOR_CONFIG:?Missing vendored Cargo configuration}" "$CARGO_HOME/config.toml"
exec "$@"
