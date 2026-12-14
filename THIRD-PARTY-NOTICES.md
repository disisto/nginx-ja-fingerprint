# Third-party notices

The module itself (`config`, `src/`) is this project's own work under the BSD-2-Clause license (see [LICENSE](LICENSE)). It implements JA3 and JA4 from their published specifications. No third-party code is copied into it.

## Included in this repository

| Component | Where | License |
|---|---|---|
| JA3 examples from the [Salesforce JA3 README](https://github.com/salesforce/ja3) (commit 502cc63, section "How it works"): two JA3 strings and their MD5 hashes | `tests/unit/test_ja.c` (`test_salesforce_readme`) | BSD-3-Clause, Copyright (c) 2017, Salesforce.com, Inc. |
| JA4 examples from [FoxIO's JA4.md](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md) (commit 820ec30): the worked example with its cipher, extension and signature algorithm lists, the no-signature-algorithms hash and the ALPN hex examples | `tests/unit/test_ja.c` (`test_foxio_*`, `test_alpn_rules`) | BSD-3-Clause, Copyright (c) 2026 FoxIO (`LICENSE-JA4`; JA4 TLS client fingerprinting only) |
| Patch against [phuslu/nginx-ssl-fingerprint](https://github.com/phuslu/nginx-ssl-fingerprint) e72f932: a fix for its issue #87, used only to build the reference in the differential test. Its context lines are from `src/nginx_ssl_fingerprint.c` of that project. | `tests/diff/nginx-ssl-fingerprint-quic-pool.patch` | context lines: BSD-2-Clause, Copyright (C) 2020-2024 Phus Lu; added lines: BSD-2-Clause, this project |

## Not included: fetched at test time

These are downloaded by the test tooling at pinned versions and are not part of this repository.

| Component | Used by | License |
|---|---|---|
| FoxIO-LLC/ja4 `pcap/` at c6469a7 (packet captures) | `make vectors-foxio` derives unit-test vectors and fuzz seeds into `build/` | The repository's license files cover its software: JA4 under BSD-3-Clause (`LICENSE-JA4`), JA4+ under the FoxIO License 1.1 (`LICENSE`). Neither names the `pcap/` directory, so data derived from it is **not redistributed** here. |
| [phuslu/nginx-ssl-fingerprint](https://github.com/phuslu/nginx-ssl-fingerprint) e72f932, including its OpenSSL and nginx patches | `tests/docker/Dockerfile.diff` (reference build) | BSD-2-Clause, Copyright (C) 2020-2024 Phus Lu |
| [nginx](https://nginx.org) 1.30.9 | test builds | BSD-2-Clause, Copyright (C) Igor Sysoev, Nginx, Inc. |
| [OpenSSL](https://www.openssl.org) 3.5.10 and 3.5.9 | tests (Alpine package 3.5.10; sources of 3.5.9 for the reference build) | Apache License 2.0 |
| Alpine Linux packages (clang/LLVM, gcc, curl, aioquic, tshark/Wireshark, tcpdump, cppcheck, …) | test images | each package's own license; Wireshark/tshark (GPL-2.0) is only run as a separate tool |

## Not implemented

JA4+ (JA4S, JA4H, JA4L, JA4X, JA4T, JA4SSH and the other JA4+ methods) is under the FoxIO License 1.1 and is not implemented here. Only JA4 (TLS client fingerprinting) is implemented. "JA4+" is a trademark of FoxIO.

## BSD-3-Clause license texts

### Salesforce JA3

Copyright (c) 2017, Salesforce.com, Inc.
All rights reserved.

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

* Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

* Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

* Neither the name of Salesforce.com nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

### FoxIO JA4 (TLS client fingerprinting)

Copyright (c) 2026 FoxIO
All rights reserved.
Software: JA4 (TLS client fingerprinting)

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

* Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

* Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

* Neither the name of FoxIO nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

## BSD-2-Clause license text (phuslu/nginx-ssl-fingerprint)

Copyright (C) 2020-2024 Phus Lu
All rights reserved.

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:
1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
