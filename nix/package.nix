# The Python package, with its systemd units (paths rewritten to the store) in lib/systemd/system.
{ lib, buildPythonApplication, hatchling, cryptography, pytestCheckHook, pytest-cov, openbao, age, keyutils, git }:

buildPythonApplication {
  pname = "unambient";
  version = "0.1.0";
  pyproject = true;
  src = lib.cleanSource ./..;

  build-system = [ hatchling ];
  dependencies = [ cryptography ];
  # unambient trust finds the repo with git and keeps its token in the session keyring with keyctl.
  makeWrapperArgs = [ "--suffix" "PATH" ":" (lib.makeBinPath [ git keyutils ]) ];

  postInstall = ''
    for u in unambientd unambient-bootstrap unambient-seal-key; do
      install -D -m 0644 systemd/$u.service $out/lib/systemd/system/$u.service
      substituteInPlace $out/lib/systemd/system/$u.service --replace-fail /usr/bin/ $out/bin/
    done
    install -D -m 0644 systemd/openbao.hcl $out/share/unambient/openbao.hcl
  '';

  # The tests start OpenBao servers on the loopback and use the kernel keyring.
  nativeCheckInputs = [ pytestCheckHook pytest-cov openbao age keyutils git ];
  preCheck = "export HOME=$(mktemp -d)"; # bao writes its token helper there
  pythonImportsCheck = [ "unambient" ];

  meta = {
    description = "Secrets brokered by workload identity instead of ambient uid access";
    homepage = "https://github.com/monperrus/unambient";
    license = lib.licenses.mit;
    mainProgram = "unambient";
    platforms = lib.platforms.linux;
  };
}
