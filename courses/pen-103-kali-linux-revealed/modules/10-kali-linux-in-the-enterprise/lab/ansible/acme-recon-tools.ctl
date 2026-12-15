# PEN-103 Module 10 - equivs control file for a custom METAPACKAGE.
#
# A metapackage ships NO files of its own; it exists only to depend on a list of
# other packages, so installing it pulls in that whole toolset. This is exactly
# how Kali's own kali-linux-* / kali-tools-* packages work.
#
# Build it (inside the control container) with:  equivs-build acme-recon-tools.ctl
# That produces acme-recon-tools_1.0_all.deb. Edit the Depends: line to change
# the fleet's standard toolset, then bump Version: and rebuild.
Section: metapackages
Priority: optional
Standards-Version: 3.9.2

Package: acme-recon-tools
Version: 1.0
Maintainer: Lab Team <lab@lab.local>
Depends: nmap, tcpdump, dnsutils
Architecture: all
Description: ACME standard reconnaissance toolkit (metapackage)
 Empty metapackage that pulls in the team's standard reconnaissance tools so a
 single install provisions a host's baseline toolset across the fleet.
