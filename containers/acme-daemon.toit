// Install as a persistent background container on ESP32:
//   jag container install acme-daemon containers/acme-daemon.toit

import acme show AcmeServiceDaemon

main:
  daemon := AcmeServiceDaemon
  daemon.run-daemon --check-interval=daemon.configured-check-interval
