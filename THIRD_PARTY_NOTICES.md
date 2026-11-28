# Bundled Qt components

The application source is MIT. Binary packages additionally contain unmodified
PySide6 Essentials 6.10.2 and shiboken6 6.10.2 wheels, with the libraries and license
texts from the corresponding upstream source tags. Their licenses are independent
of the MIT application license. Original wheels carry LGPL/GPL license metadata but
do not bundle the license-text inventory; this package supplies it separately under
`/usr/lib/vpn-app-isolation/licenses`. The 43 source license files cover the collected
PySide/QtBase/QtDeclarative/QtSvg/QtTools/QtWayland source-tag inventories. Consult
upstream component source notices for applicability, copyright and third-party attribution.
No static linkage is introduced. Users may replace the bundled libraries with
compatible modified versions; Python imports them dynamically.

Upstream distributions and corresponding source:
- https://pypi.org/project/PySide6-Essentials/6.10.2/
- https://pypi.org/project/shiboken6/6.10.2/
- https://download.qt.io/official_releases/QtForPython/pyside6/PySide6-6.10.2-src/
- https://download.qt.io/official_releases/qt/6.10/6.10.2/submodules/
- https://code.qt.io/cgit/pyside/pyside-setup.git/tag/?h=v6.10.2

The lock file records exact wheel hashes. Downloading and unpacking happens only
in the unprivileged build. No pip installation is performed by the root service
or on the target computer. Bundling avoids a PySide6 package dependency missing
from Ubuntu 24.04 repositories. Ubuntu 24.04 runtime acceptance is still NOT RUN.
