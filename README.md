<div align="center">

[![Typing SVG](https://readme-typing-svg.demolab.com?font=Share+Tech+Mono&weight=400&size=22&duration=3000&pause=1500&color=F4C967&center=true&vCenter=true&multiline=true&repeat=true&random=false&width=720&height=80&lines=cybrdude+%2F%2F+Layau+Eulizier+Jr.;vulnerability+research+%E2%80%A2+attack+surface+management;agentic+AI+security+%E2%80%A2+authorization+boundaries;coordinated+disclosure+%E2%80%A2+open-source+security+tooling)](https://git.io/typing-svg)

---
<p>
<img src="https://img.shields.io/badge/CISSP-ACTIVE-F4C967?style=flat-square&labelColor=0A1F4D" />
<img src="https://img.shields.io/badge/USAF-VETERAN-7AA0DC?style=flat-square&labelColor=0A1F4D" />
<img src="https://img.shields.io/badge/STATUS-RESEARCHING-34D399?style=flat-square&labelColor=0A1F4D" />
</p>

</div>

### `RESEARCH FOCUS`

`Agentic AI Security` &nbsp;·&nbsp; `Authorization Boundaries` &nbsp;·&nbsp; `Attack Surface Management` &nbsp;·&nbsp; `Service Mesh Security` &nbsp;·&nbsp; `ML Runtime Security` &nbsp;·&nbsp; `Coordinated Vulnerability Disclosure`

---

### `OPERATOR PROFILE`

AI incident manager, cybersecurity practitioner, independent vulnerability researcher, and open-source security tooling contributor.

Current research centers on **trust boundaries in multi-agent AI systems**; how autonomous agents, service identities, and humans are distinguished (or fail to be distinguished) by the authorization models that gate consequential actions.

Founder of **[NetGuard 24/7 LLC](https://netguard24-7.com)** &nbsp;·&nbsp; coordinated disclosure, cybersecurity tooling, threat intelligence.

---

### `COORDINATED DISCLOSURES`

Upstream remediations where I authored or co-authored the patch, the advisory, or both.

| Finding | Project | Status | Disposition |
|:--|:--|:--|:--|
| **ADK A2A human-in-the-loop confused deputy** · CWE-346 | [google/adk-python](https://github.com/google/adk-python) | 🟡 Merged · reverted · maintainer redesign pending | [PR #6462](https://github.com/google/adk-python/pull/6462) · [`9e9eaa6`](https://github.com/google/adk-python/commit/9e9eaa69bdcc16f004af9c63f40f1dae6404c29b) · revert [`9a32eba`](https://github.com/google/adk-python/commit/9a32eba1e271981fd079bdee489b9159c6ecc72a) · [#7569](https://github.com/google/adk-python/issues/7569) · [PR #7134](https://github.com/google/adk-python/pull/7134) · [PR #7572](https://github.com/google/adk-python/pull/7572) closed Dec 11, 2026 |
| **Envoy `jwt_authn` authentication bypass** · CWE-287 | [envoyproxy/envoy](https://github.com/envoyproxy/envoy) | ✅ Merged | [PR #43630](https://github.com/envoyproxy/envoy/pull/43630) · [`6d005fe`](https://github.com/envoyproxy/envoy/commit/6d005fef127c86b38a4a902fbc8333bd113e5c8b) |
| **Envoy `geoip` client-supplied geolocation header passthrough** · CWE-345 | [envoyproxy/envoy](https://github.com/envoyproxy/envoy) | ✅ Merged | [#48362](https://github.com/envoyproxy/envoy/issues/48362) · [PR #48363](https://github.com/envoyproxy/envoy/pull/48363) · [`4a0a639`](https://github.com/envoyproxy/envoy/commit/4a0a639de6b7b427c0d1924f093e35d96e6e05f2) |
| **TFLite uint64 external-offset overflow** · CWE-190 | [tensorflow/tensorflow](https://github.com/tensorflow/tensorflow) · [google-ai-edge/LiteRT](https://github.com/google-ai-edge/LiteRT) | ✅ Merged · verifier tests in review | [#116632](https://github.com/tensorflow/tensorflow/issues/116632) · [PR #116631](https://github.com/tensorflow/tensorflow/pull/116631) · [PR #123123](https://github.com/tensorflow/tensorflow/pull/123123) · [`0cc39b9`](https://github.com/tensorflow/tensorflow/commit/0cc39b9de3cea7a539792b63743cebce30ba3a19) · LiteRT [PR #10506](https://github.com/google-ai-edge/LiteRT/pull/10506) · [PR #10223](https://github.com/google-ai-edge/LiteRT/pull/10223) · [#8180](https://github.com/google-ai-edge/LiteRT/issues/8180) closed as completed Nov 11, 2026 |
| **`flatbuffer_utils` out-of-range Buffer offset/size** | [google-ai-edge/LiteRT](https://github.com/google-ai-edge/LiteRT) | 🟡 In review · re-approval pending | [PR #7028](https://github.com/google-ai-edge/LiteRT/pull/7028) |
| **ReactGhost: React Flight trust-boundary research** · VINCE case VU#692236 | React ecosystem | Published Apr 24, 2026 · vendor declined · case closed Nov 12, 2026, no CVE | [reactghost.com](https://reactghost.com) |
| **Firebase Resize Images: declared-type gate reaches unsupported image decoders** · CWE-20 / CWE-1395 | [firebase/extensions](https://github.com/firebase/extensions) | 🟡 Reproduced by maintainer · dependency update merged · loader allowlist in review | [#3246](https://github.com/firebase/extensions/issues/3246) · [PR #3247](https://github.com/firebase/extensions/pull/3247) · maintainer [PR #3364](https://github.com/firebase/extensions/pull/3364) |

**Featured: Google ADK human-in-the-loop bypass over A2A.** Identified and authored the fix for a trust-boundary failure in Google's Agent Development Kit, where a tool confirmation arriving over the Agent-to-Agent protocol could satisfy the human-approval gate gating confirmation-protected tools. The confirmation check keyed on the protocol message role (`role="user"`) rather than on message provenance, so a remote agent could effectively self-approve actions that were designed to require a person. Reported through Google's VRP; public issue [#6461](https://github.com/google/adk-python/issues/6461), fix merged to `main` as [`9e9eaa6`](https://github.com/google/adk-python/commit/9e9eaa69bdcc16f004af9c63f40f1dae6404c29b). The patch rejects A2A-originated tool confirmations so machine provenance is preserved across the boundary. That first fix was reverted on Aug 20, 2026 ([`9a32eba`](https://github.com/google/adk-python/commit/9a32eba1e271981fd079bdee489b9159c6ecc72a)) after it blocked legitimate confirmations; the proposed successor, [PR #7134](https://github.com/google/adk-python/pull/7134), replaces the channel heuristic with a `CallerPrincipal` carried on the invocation context: the serving layer records whether it authenticated the caller, and the confirmation processor refuses an approval that lacks verified human provenance, with strict mode behind the feature registry. A follow-up, [PR #7572](https://github.com/google/adk-python/pull/7572), proposed the same principal for the ADK API server's `/run` and `/run_sse` routes, where a deployment's own authentication can record the caller and an unauthenticated request can no longer stand in for the operator. On Dec 11, 2026 the maintainers closed #7572 and said they will not take the core `Runner` and `InvocationContext` changes in #7134, favoring a decoupled ContextVar and opt-in plugin design. The behaviour remains tracked in [#7569](https://github.com/google/adk-python/issues/7569).

> **Protocol role ≠ security principal ≠ human authority.**
> As agentic systems mature, authorization models have to treat autonomous agents as distinct actors and read the *absence* of verified human provenance as denial, not consent.

**Featured: Envoy `jwt_authn` confused-deputy fix.** Authored the fix for an authorization-boundary failure in Envoy's JWT filter where `extract_only_without_validation` paired with `claim_to_headers` produced HTTP headers indistinguishable from cryptographically validated ones, letting a forged `alg:none` token satisfy downstream RBAC. Reported through Envoy's private security advisory process (GHSA-gr4r-79wp-5w3x, reporter credit accepted); the public PR added a `verification_status_header` field with runtime-guarded staged rollout. Merged into `main` on May 4, 2026 as commit `6d005fe`.

**Featured: Envoy `geoip` header sanitization.** The HTTP geoip filter wrote a geolocation header only when the provider had a value for it and never removed one, so a client-supplied `x-geo-country` or `x-geo-anon-vpn` reached the upstream unchanged whenever the lookup had nothing to say: an address absent from the database, a lookup error, or a request whose lookup was skipped. Downstream RBAC, ext_authz or application logic could not tell such a header from one Envoy set. The fix adds an additive `Driver::geoHeaderNames()` to the provider interface, has the MaxMind provider report its configured keys, and removes them at the start of `decodeHeaders` before any path that returns without a lookup, behind `envoy.reloadable_features.geoip_sanitize_geo_headers`. Public issue [#48362](https://github.com/envoyproxy/envoy/issues/48362); merged into `main` on Oct 16, 2026 as commit `4a0a639`.

---

### `UPSTREAM SECURITY WORK IN REVIEW`

Active coordinated-disclosure patches submitted upstream to Google and OSS projects. States current as of December 2026.

| Contribution | Project | State | Reference |
|:--|:--|:--|:--|
| `tflite::Verify()` regression tests for the uint64 external-offset wrap | [google-ai-edge/LiteRT](https://github.com/google-ai-edge/LiteRT) | In review | [PR #10223](https://github.com/google-ai-edge/LiteRT/pull/10223) |
| ADK `CallerPrincipal` gate for human-in-the-loop confirmations | [google/adk-python](https://github.com/google/adk-python) | Open · maintainers plan a different design | [PR #7134](https://github.com/google/adk-python/pull/7134) |
| Genkit dev server: control endpoints refuse cross-site and DNS-rebinding requests | [genkit-ai/genkit](https://github.com/genkit-ai/genkit) | Consolidated into maintainer PR · co-authored · in review | [PR #7699](https://github.com/genkit-ai/genkit/pull/7699) · supersedes [PR #5803](https://github.com/genkit-ai/genkit/pull/5803) |
| Resize Images extension: sharp ^0.35.5 and a libvips loader allowlist matching the supported content types | [firebase/extensions](https://github.com/firebase/extensions) | In review | [PR #3247](https://github.com/firebase/extensions/pull/3247) |
| Functions Framework for Node.js: trust one proxy hop by default instead of every `X-Forwarded-*` value | [GoogleCloudPlatform/functions-framework-nodejs](https://github.com/GoogleCloudPlatform/functions-framework-nodejs) | In review | [#807](https://github.com/GoogleCloudPlatform/functions-framework-nodejs/issues/807) · [PR #808](https://github.com/GoogleCloudPlatform/functions-framework-nodejs/pull/808) |

Additional memory-safety and path-traversal disclosures in TensorFlow, LiteRT, and MediaPipe are under vendor review.

---

### `OPEN-SOURCE TOOLING`

| Project | Description | Stack |
|:--|:--|:--|
| [**CitrixScan**](https://github.com/cybrdude/citrixscan) | Citrix NetScaler ADC/Gateway security scanner. 26 CVEs, 10 fingerprint vectors, GZIP timestamp analysis, IoC detection. | Python |
| [**cve-2026-1731-scanner**](https://github.com/cybrdude/cve-2026-1731-scanner) | Passive scanner for CVE-2026-1731 (BeyondTrust Remote Support / PRA pre-auth RCE). Defensive and educational use. | Python |
| [**ADK caller-principal gate**](https://github.com/google/adk-python/pull/7134) | Upstream proposal, open (the maintainers plan a ContextVar and opt-in plugin design instead): `CallerPrincipal` on the invocation context, populated at the A2A edge, so confirmation-protected tools refuse approvals without verified human provenance. | Python |
| [**TFLite interpreter fuzz target**](https://github.com/tensorflow/tensorflow/pull/123123) | Upstream contribution, merged Oct 2026: FuzzTest harness for model load, interpreter build and invoke, plus overflow-safe external-offset bounds checks and regression tests in `interpreter_builder.cc`. | C++ |
| [**Envoy `jwt_authn` patch**](https://github.com/envoyproxy/envoy/pull/43630) | Upstream contribution: `verification_status_header` field, runtime guard, RBAC integration example, security-considerations docs. | C++ |
| [**Envoy `geoip` patch**](https://github.com/envoyproxy/envoy/pull/48363) | Upstream contribution, merged Oct 2026: `Driver::geoHeaderNames()` on the geolocation provider interface, header removal before the lookup, runtime guard, unit and integration tests against the MaxMind test databases. | C++ |
| [**OSV-SCALIBR PayPal detector**](https://github.com/google/osv-scalibr/pull/1815) | Upstream contribution, merged Dec 2026: PayPal REST API secret detector and OAuth2 validator for the Veles secret scanner. | Go |

### `GITHUB TELEMETRY`

<div align="center">

<img src="https://streak-stats.demolab.com/?user=cybrdude&background=0A1F4D&hide_border=true&stroke=F4C967&ring=F4C967&fire=E0A832&currStreakLabel=F4C967&sideLabels=A8C0E0&currStreakNum=FFFFFF&sideNums=FFFFFF&dates=7AA0DC" />

</div>

---

### `CONNECT`

<div align="center">

<p>
<a href="https://netguard24-7.com"><img src="https://img.shields.io/badge/NETGUARD_24%2F7-OPERATIONAL-F4C967?style=for-the-badge&labelColor=0A1F4D" /></a>
<a href="https://linkedin.com/in/layau"><img src="https://img.shields.io/badge/LINKEDIN-CONNECT-7AA0DC?style=for-the-badge&logo=linkedin&logoColor=white&labelColor=0A1F4D" /></a>
<a href="https://orcid.org/0009-0007-9576-1345"><img src="https://img.shields.io/badge/ORCID-RESEARCH-A6CE39?style=for-the-badge&logo=orcid&logoColor=white&labelColor=0A1F4D" /></a>
<a href="https://buymeacoffee.com/NetGuard247"><img src="https://img.shields.io/badge/SUPPORT-SPONSOR-E0A832?style=for-the-badge&logo=buy-me-a-coffee&logoColor=white&labelColor=0A1F4D" /></a>
</p>

<sub>Cybersecurity Research · Threat Intelligence · Coordinated Disclosure</sub>

</div>
