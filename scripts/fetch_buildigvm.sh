#!/usr/bin/env bash
#
# SPDX-License-Identifier: Apache-2.0

set -e
commit=58264592c62ca8828de4874870de0fd2e8ae3dbf
git clone --quiet --no-checkout https://gitlab.com/qemu-project/buildigvm.git "$1"
git -C "$1" checkout --quiet --detach "$commit"
