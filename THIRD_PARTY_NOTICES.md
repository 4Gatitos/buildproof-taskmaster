# Third-party dependency inventory

**Observed:** 2026-08-26 from the installed metadata of the exact versions in
`requirements.lock`.

BuildProof's own source and synthetic fixtures are offered under [MIT](LICENSE).
The source wheel does not vendor the packages below. The prepared container
installs them from the lock, so their upstream licenses and notices still
apply. This inventory records package metadata; it is not legal advice and does
not replace Jan's final license review or the license files distributed by each
package.

| Package | Version | Observed license metadata |
| --- | --- | --- |
| annotated-doc | 0.0.5 | MIT |
| annotated-types | 0.8.0 | MIT |
| anyio | 4.14.2 | MIT |
| certifi | 2026.7.22 | MPL-2.0 |
| cffi | 2.1.1 | MIT-0 |
| charset-normalizer | 3.5.1 | MIT |
| click | 8.5.0 | BSD-3-Clause |
| colorama | 0.4.6 | BSD |
| cryptography | 50.0.1 | Apache-2.0 OR BSD-3-Clause |
| distro | 1.9.0 | Apache-2.0 |
| editables | 0.5 | MIT |
| fastapi | 0.141.1 | MIT |
| google-api-core | 2.34.0 | Apache-2.0 |
| google-auth | 2.57.0 | Apache-2.0 |
| google-cloud-core | 2.7.0 | Apache-2.0 |
| google-cloud-firestore | 2.29.0 | Apache-2.0 |
| google-genai | 2.20.0 | Apache-2.0 |
| googleapis-common-protos | 1.75.2 | Apache-2.0 |
| grpcio | 1.83.0 | Apache-2.0 |
| grpcio-status | 1.83.0 | Apache-2.0 |
| h11 | 0.16.0 | MIT |
| hatchling | 1.27.0 | MIT |
| httpcore | 1.0.9 | BSD-3-Clause |
| httptools | 0.8.0 | MIT |
| httpx | 0.28.1 | BSD-3-Clause |
| idna | 3.19 | BSD-3-Clause |
| iniconfig | 2.3.0 | MIT |
| packaging | 26.3 | Apache-2.0 OR BSD-2-Clause |
| pathspec | 1.1.1 | MPL-2.0 |
| pluggy | 1.6.0 | MIT |
| proto-plus | 1.28.4 | Apache-2.0 |
| protobuf | 7.36.0 | BSD-3-Clause |
| pyasn1 | 0.6.4 | BSD-2-Clause |
| pyasn1_modules | 0.4.2 | BSD |
| pycparser | 3.0 | BSD-3-Clause |
| pydantic | 2.13.4 | MIT |
| pydantic_core | 2.46.4 | MIT |
| Pygments | 2.21.0 | BSD-2-Clause |
| pytest | 9.1.1 | MIT |
| python-dotenv | 1.2.3 | BSD-3-Clause |
| PyYAML | 6.0.3 | MIT |
| requests | 2.34.2 | Apache-2.0 |
| sniffio | 1.3.1 | MIT OR Apache-2.0 |
| starlette | 1.6.0 | BSD-3-Clause |
| tenacity | 9.1.4 | Apache-2.0 |
| trove-classifiers | 2026.6.1.19 | Apache-2.0 |
| typing-inspection | 0.4.4 | MIT |
| typing_extensions | 4.16.0 | PSF-2.0 |
| urllib3 | 2.7.0 | MIT |
| uvicorn | 0.52.4 | BSD-3-Clause |
| watchfiles | 1.2.0 | MIT |
| websockets | 16.1.1 | BSD-3-Clause |

## External video-verification executables (not bundled or locked)

`yt-dlp` and `ffprobe` are operator-provided executables used only by the
read-only public-video evidence producer. They are not Python dependencies,
are not bundled in the source wheel/container, and intentionally do not appear
as rows in the 1:1 `requirements.lock` table above.

The tool observations used to prepare this evidence lane were:

- `yt-dlp`: `2026.03.17`;
- `ffprobe`: build/version output identifying `2026-03-31`.

Verify them immediately before a final video capture:

```powershell
$YtDlp = Get-Command 'yt-dlp' -ErrorAction Stop
$YtDlpVersion = (& $YtDlp.Source --version).Trim()
if ($LASTEXITCODE -ne 0 -or $YtDlpVersion -ne '2026.03.17') {
  throw 'HOLD: yt-dlp missing or not the reviewed 2026.03.17 observation.'
}

$Ffprobe = Get-Command 'ffprobe' -ErrorAction Stop
$FfprobeVersion = (& $Ffprobe.Source -version | Select-Object -First 1)
if ($LASTEXITCODE -ne 0 -or $FfprobeVersion -notmatch '2026-03-31') {
  throw 'HOLD: ffprobe missing or not the reviewed 2026-03-31 observation.'
}
```

Absence, a non-zero exit, or a changed/unreviewed observation is fail-closed:
retain `HOLD`, review the executable's provenance/version/license, and do not
claim public-video duration or metadata verification. `yt-dlp` performs the
public metadata read; `ffprobe` reads the local final file. Neither tool's raw
output is a third-party attestation, and neither substitutes for the public URL
and final visible-video review.

Before any public container or repository release:

1. preserve the upstream license files installed with each distribution;
2. verify this table against the final unchanged `requirements.lock`;
3. review MPL-2.0 obligations for the unmodified `certifi` and `pathspec`
   distributions; and
4. remove any dependency that is not actually needed rather than claiming it
   as a used technology.
