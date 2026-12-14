#!/usr/bin/env python3
"""Cynthion configure-path probe for APPLEWORM preflight/auto-recover.

Liveness (cynthion.Cynthion() opens, apollo answers) does NOT prove the board
can be driven: the SET_CONFIGURATION zero-length status-stage ACK (control_send
to the Moondancer backend) can time out while GET_DESCRIPTOR reads still work,
so macOS instantiates ZERO IOUSBHostInterface children. This probe exercises
that exact write path with a benign single-interface, zero-endpoint, class-0xFF
gadget (no attack, no endpoints) and reports whether configure completes.

Exit codes (machine-readable PROBE_RESULT on stdout):
  0  CONFIGURED              -- SET_CONFIGURATION ACK completed; board drivable
  1  CONTROL_SEND_TIMEOUT    -- the known wedge; survives USB/FPGA/SoC resets,
                                needs a VBUS power-cycle (physical replug, or
                                uhubctl if on a PPPS hub)
  1  NO_SET_CONFIG / ERROR   -- host never configured, or other gadget error
  2  ENV_FAIL                -- facedancer/cynthion stack not importable
"""
import logging
import struct
import sys
import time

try:
    from facedancer import USBConfiguration, USBDevice, USBInterface
    from facedancer.request import USBControlRequest  # noqa: F401 (API presence check)
    from facedancer.types import DeviceSpeed
except Exception as e:  # pragma: no cover
    print("PROBE_RESULT:ENV_FAIL %s:%s" % (type(e).__name__, e))
    sys.exit(2)

logging.disable(logging.CRITICAL)

WINDOW_S = 10.0
_SEEN = {"set_config": False}


def _iface_descriptor():
    d = bytearray(9)
    d[0] = 9; d[1] = 0x04; d[2] = 0; d[3] = 0; d[4] = 0
    d[5] = 0xFF; d[6] = 0x00; d[7] = 0x00; d[8] = 0
    return bytes(d)


def _config_descriptor(total_len):
    d = bytearray(9)
    d[0] = 9; d[1] = 0x02
    struct.pack_into("<H", d, 2, total_len)
    d[4] = 1; d[5] = 1; d[6] = 0; d[7] = 0x80; d[8] = 50
    return bytes(d)


class _MinDevice(USBDevice):
    def __init__(self, raw_config):
        self.raw_config = raw_config
        super().__init__(
            vendor_id=0x1209, product_id=0xECD2,
            manufacturer_string="AVHS", product_string="AVHS Configure Probe",
            device_class=0, device_subclass=0, protocol_revision_number=0,
            device_speed=DeviceSpeed.HIGH, usb_spec_version=0x0200,
        )

    def handle_request(self, request):
        # Serve our config descriptor; flag SET_CONFIGURATION; delegate the rest
        # (SET_CONFIGURATION's status-stage ACK is handled by super -> control_send).
        if request.request_type == 0x80 and request.request == 0x06 and (request.value >> 8) == 0x02:
            request.reply(self.raw_config[: request.length])
            return
        if request.request_type == 0x00 and request.request == 0x09:
            _SEEN["set_config"] = True
        super().handle_request(request)


def main():
    body = _iface_descriptor()
    raw_config = _config_descriptor(9 + len(body)) + body

    device = _MinDevice(raw_config)
    iface = USBInterface(number=0, alternate=0, class_number=0xFF,
                         subclass_number=0, protocol_number=0, endpoints={})
    config = USBConfiguration(number=1, max_power=50, self_powered=False, interfaces={0: iface})
    device.add_configuration(config)
    config.parent = device
    iface.parent = config

    err = None
    try:
        device.connect()
        t0 = time.time()
        while time.time() - t0 < WINDOW_S:
            device.backend.service_irqs()
            time.sleep(0.01)
    except Exception as e:
        err = "%s:%s" % (type(e).__name__, e)
    finally:
        try:
            device.disconnect()
        except Exception:
            pass

    if err and any(k in err for k in ("Timeout", "TIMEOUT", "struct")):
        print("PROBE_RESULT:CONTROL_SEND_TIMEOUT %s" % err[:140])
        sys.exit(1)
    if _SEEN["set_config"] and not err:
        print("PROBE_RESULT:CONFIGURED")
        sys.exit(0)
    if err:
        print("PROBE_RESULT:ERROR %s" % err[:140])
        sys.exit(1)
    print("PROBE_RESULT:NO_SET_CONFIG host never issued SET_CONFIGURATION within %.0fs" % WINDOW_S)
    sys.exit(1)


if __name__ == "__main__":
    main()
