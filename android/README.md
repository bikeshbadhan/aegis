# AEGIS Android Client

Kotlin + Jetpack Compose mobile client for the AEGIS Cloudflare Worker backend (`../`).

## Implemented Components
- **Interception & Intake**: Default Browser Role (`ACTION_VIEW` for `http`/`https`), Android Share Sheet (`ACTION_SEND`), manual URL/SMS paste, and CameraX + ZXing QR scanner (`QrScannerScreen`).
- **On-Device Engines**:
  - `LocalUrlParser`: strips `#fragment`, validates IDNA/Punycode, blocks dangerous schemes, flags shorteners and sensitive token/reset links.
  - `HomographAnalyzer`: detects mixed-script Unicode homographs, zero-width control chars, digit/hyphen look-alikes, and brand+keyword spoofing.
  - `SafeBrowsingHasher`: generates Safe Browsing canonical URL expressions and 4-byte SHA-256 prefixes aligned with `../src/threat-db.ts`.
  - `HostReputationCache`: HMAC-SHA256 device-keyed cache stored in `EncryptedSharedPreferences` (`ttlSeconds <= 900`, skips `0` and `UNABLE_TO_VERIFY`).
- **Transport & Backend Integration**:
  - `TransportInspector`: bounded manual `OkHttp` redirect and HTTPS/TLS certificate analysis (`followRedirects = false`).
  - `AegisApiClient`: integrates with `/health`, `/v1/check`, `/v1/url-hashes`, `/v1/threat-hashes`, `/v1/url-intel`, and `/v1/public-scan` (`/result`).
- **Protected Browsing**:
  - `BrowserHandoffManager`: hands cleared links off to an external browser / Custom Tab (excluding `com.aegis.android` to prevent loops).
  - `HardenedWebViewScreen`: optional restricted in-app WebView (`allowFileAccess = false`, `MIXED_CONTENT_NEVER_ALLOW`, download blocking, and cross-domain re-interception).

## Local Development Setup
1. Start the local Worker from the repository root:
   ```sh
   npm.cmd run setup
   npm.cmd run dev
   ```
2. Open `android/` in **Android Studio**.
   - In `debug` builds, `app/build.gradle.kts` automatically reads `AEGIS_TOKEN` from `../.dev.vars` (when present) into `BuildConfig.DEBUG_AEGIS_TOKEN`.
   - For the **Android Emulator**, keep the default URL `http://10.0.2.2:8787`.
   - For a **USB test phone**, run `adb reverse tcp:8787 tcp:8787` and change the base URL in AEGIS Settings to `http://127.0.0.1:8787`.
3. Run JVM unit tests and build the debug APK:
   ```sh
   .\gradlew.bat testDebugUnitTest assembleDebug
   ```
