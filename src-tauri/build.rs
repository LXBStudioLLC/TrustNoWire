fn main() {
    // Point the linker to the Npcap SDK lib directory
    if cfg!(feature = "capture") {
        if let Some(home) = std::env::var_os("USERPROFILE") {
            let sdk_path = std::path::PathBuf::from(home).join("npcap-sdk").join("Lib").join("x64");
            if sdk_path.exists() {
                println!("cargo:rustc-link-search=native={}", sdk_path.display());
            }
        }
    }

    // Embed Windows manifest — require admin for release builds (UAC prompt),
    // but use default elevation for dev so `tauri dev` works without an elevated terminal
    let profile = std::env::var("PROFILE").unwrap_or_default();
    let elevation = if profile == "release" {
        "requireAdministrator"
    } else {
        "asInvoker"
    };

    let manifest = format!(r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls"
        version="6.0.0.0" processorArchitecture="*"
        publicKeyToken="6595b64144ccf1df" language="*" />
    </dependentAssembly>
  </dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="{elevation}" uiAccess="false" />
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{{35138b9a-5d96-4fbd-8e2d-a2440225f93a}}" />
      <supportedOS Id="{{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}}" />
      <supportedOS Id="{{1f676c76-80e1-4239-95bb-83d0f6d0da78}}" />
      <supportedOS Id="{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}" />
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, PerMonitor</dpiAwareness>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">True</dpiAware>
    </windowsSettings>
  </application>
</assembly>"#);

    tauri_build::try_build(
        tauri_build::Attributes::new()
            .windows_attributes(tauri_build::WindowsAttributes::new().app_manifest(&manifest)),
    )
    .expect("failed to run tauri build");
}
