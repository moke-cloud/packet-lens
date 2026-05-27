// electron-builder afterPack hook: flip electron fuses on the packaged binary.
// https://www.electronjs.org/docs/latest/tutorial/fuses
//
// electron-builder 25 はトップレベル `electronFuses` 設定を受け付けないので、
// `@electron/fuses` を packaging 後に直接 binary に適用する。
// @electron/fuses v2 は ESM-only なので dynamic import で読み込む。
//
// 注意: GrantFileProtocolExtraPrivileges を false にすると asar 内 index.html
// の loadFile が ERR_FILE_NOT_FOUND になる (実機確認済み, Electron 41 + electron-builder 25)。
// EnableEmbeddedAsarIntegrityValidation + OnlyLoadAppFromAsar も
// electron-builder が integrity hash を埋めた後で flipFuses する順序により壊れる。
// したがってここでは「明確に安全に絞れる」node モード系のみフリップする。

const path = require('path');

exports.default = async function afterPack(context) {
  const { flipFuses, FuseV1Options, FuseVersion } = await import('@electron/fuses');

  const { electronPlatformName, appOutDir, packager } = context;
  const ext =
    electronPlatformName === 'darwin'
      ? '.app'
      : electronPlatformName === 'win32'
        ? '.exe'
        : '';
  const productFilename = packager.appInfo.productFilename;
  const electronBinaryPath = path.join(appOutDir, `${productFilename}${ext}`);

  await flipFuses(electronBinaryPath, {
    version: FuseVersion.V1,
    resetAdHocDarwinSignature: electronPlatformName === 'darwin',

    // node モードでの起動・デバッガ注入・任意 NODE_OPTIONS を全部止める
    [FuseV1Options.RunAsNode]: false,
    [FuseV1Options.EnableNodeOptionsEnvironmentVariable]: false,
    [FuseV1Options.EnableNodeCliInspectArguments]: false,
    // OS 鍵束で cookie を暗号化
    [FuseV1Options.EnableCookieEncryption]: true,
  });

  console.log(`[afterPack] fuses applied (node-mode hardening): ${electronBinaryPath}`);
};
