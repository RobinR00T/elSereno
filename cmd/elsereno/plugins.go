package main

import (
	"local/elsereno/internal/core"
	"local/elsereno/internal/protocols/atg"
	"local/elsereno/internal/protocols/atmodem"
	"local/elsereno/internal/protocols/bacnet"
	"local/elsereno/internal/protocols/banner"
	"local/elsereno/internal/protocols/codesys"
	"local/elsereno/internal/protocols/cwmp"
	"local/elsereno/internal/protocols/dlms"
	"local/elsereno/internal/protocols/dnp3"
	"local/elsereno/internal/protocols/enip"
	"local/elsereno/internal/protocols/finsudp"
	"local/elsereno/internal/protocols/fox"
	"local/elsereno/internal/protocols/gesrtp"
	"local/elsereno/internal/protocols/hartip"
	"local/elsereno/internal/protocols/iax2"
	"local/elsereno/internal/protocols/iec104"
	"local/elsereno/internal/protocols/knxip"
	"local/elsereno/internal/protocols/mbustcp"
	"local/elsereno/internal/protocols/melsoft"
	"local/elsereno/internal/protocols/mms"
	"local/elsereno/internal/protocols/modbus"
	"local/elsereno/internal/protocols/mqtt"
	"local/elsereno/internal/protocols/opcua"
	"local/elsereno/internal/protocols/opcuahttps"
	"local/elsereno/internal/protocols/pbxhttp"
	"local/elsereno/internal/protocols/pcworx"
	"local/elsereno/internal/protocols/proconos"
	"local/elsereno/internal/protocols/profinetcm"
	"local/elsereno/internal/protocols/redlion"
	"local/elsereno/internal/protocols/s7"
	"local/elsereno/internal/protocols/sip"
	"local/elsereno/internal/protocols/slmp"
	"local/elsereno/internal/protocols/tristation"
	"local/elsereno/internal/protocols/twincat"
	"local/elsereno/internal/protocols/vnc"
	"local/elsereno/internal/protocols/xot"
)

// init registers the default (read-only) plugin set. Offensive plugins
// are registered in plugins_offensive.go behind the `offensive` build
// tag (ADR-004, ADR-009).
func init() {
	core.Register(core.Plugin{PluginMetadata: banner.Default().Metadata(), Factory: func() core.Protocol { return banner.Default() }})
	core.Register(core.Plugin{PluginMetadata: xot.Default().Metadata(), Factory: func() core.Protocol { return xot.Default() }})
	core.Register(core.Plugin{PluginMetadata: atmodem.Default().Metadata(), Factory: func() core.Protocol { return atmodem.Default() }})
	core.Register(core.Plugin{PluginMetadata: modbus.Default().Metadata(), Factory: func() core.Protocol { return modbus.Default() }})
	core.Register(core.Plugin{PluginMetadata: s7.Default().Metadata(), Factory: func() core.Protocol { return s7.Default() }})
	// s7-exposure: opt-in deep exposure probe (DefaultPort 0 keeps it out
	// of the default scan/discover sweep; runs only via --plugin s7-exposure).
	core.Register(core.Plugin{PluginMetadata: s7.DefaultExposure().Metadata(), Factory: func() core.Protocol { return s7.DefaultExposure() }})
	core.Register(core.Plugin{PluginMetadata: enip.Default().Metadata(), Factory: func() core.Protocol { return enip.Default() }})
	core.Register(core.Plugin{PluginMetadata: bacnet.Default().Metadata(), Factory: func() core.Protocol { return bacnet.Default() }})
	core.Register(core.Plugin{PluginMetadata: dnp3.Default().Metadata(), Factory: func() core.Protocol { return dnp3.Default() }})
	core.Register(core.Plugin{PluginMetadata: iec104.Default().Metadata(), Factory: func() core.Protocol { return iec104.Default() }})
	core.Register(core.Plugin{PluginMetadata: mqtt.Default().Metadata(), Factory: func() core.Protocol { return mqtt.Default() }})
	core.Register(core.Plugin{PluginMetadata: hartip.Default().Metadata(), Factory: func() core.Protocol { return hartip.Default() }})
	core.Register(core.Plugin{PluginMetadata: fox.Default().Metadata(), Factory: func() core.Protocol { return fox.Default() }})
	core.Register(core.Plugin{PluginMetadata: atg.Default().Metadata(), Factory: func() core.Protocol { return atg.Default() }})
	core.Register(core.Plugin{PluginMetadata: opcua.Default().Metadata(), Factory: func() core.Protocol { return opcua.Default() }})
	// opcua-exposure: opt-in deep exposure probe (DefaultPort 0 keeps it out
	// of the default scan/discover sweep; runs only via --plugin opcua-exposure).
	core.Register(core.Plugin{PluginMetadata: opcua.DefaultExposure().Metadata(), Factory: func() core.Protocol { return opcua.DefaultExposure() }})
	// v2.35: OPC UA HTTPS binding (Part 6), separate plugin for the
	// HTTPS transport since it has different default port (4843),
	// different framing (HTTP over TLS), and different failure modes
	// than the existing opcua plugin (raw UA-TCP on 4840).
	core.Register(core.Plugin{PluginMetadata: opcuahttps.Default().Metadata(), Factory: func() core.Protocol { return opcuahttps.Default() }})
	core.Register(core.Plugin{PluginMetadata: sip.Default().Metadata(), Factory: func() core.Protocol { return sip.Default() }})
	core.Register(core.Plugin{PluginMetadata: iax2.Default().Metadata(), Factory: func() core.Protocol { return iax2.Default() }})
	core.Register(core.Plugin{PluginMetadata: pbxhttp.Default().Metadata(), Factory: func() core.Protocol { return pbxhttp.Default() }})
	core.Register(core.Plugin{PluginMetadata: cwmp.Default().Metadata(), Factory: func() core.Protocol { return cwmp.Default() }})
	core.Register(core.Plugin{PluginMetadata: finsudp.Default().Metadata(), Factory: func() core.Protocol { return finsudp.Default() }})
	core.Register(core.Plugin{PluginMetadata: slmp.Default().Metadata(), Factory: func() core.Protocol { return slmp.Default() }})
	// melsoft: the GX Works engineering protocol on the MELSEC CPU's MELSOFT
	// communication port, TCP/5007 (0x57/0xD7 marker), distinct from slmp's
	// MC 3E frames. Both default to 5007; the registry keys by name.
	core.Register(core.Plugin{PluginMetadata: melsoft.Default().Metadata(), Factory: func() core.Protocol { return melsoft.Default() }})
	core.Register(core.Plugin{PluginMetadata: gesrtp.Default().Metadata(), Factory: func() core.Protocol { return gesrtp.Default() }})
	core.Register(core.Plugin{PluginMetadata: knxip.Default().Metadata(), Factory: func() core.Protocol { return knxip.Default() }})
	core.Register(core.Plugin{PluginMetadata: mbustcp.Default().Metadata(), Factory: func() core.Protocol { return mbustcp.Default() }})
	core.Register(core.Plugin{PluginMetadata: dlms.Default().Metadata(), Factory: func() core.Protocol { return dlms.Default() }})
	core.Register(core.Plugin{PluginMetadata: codesys.Default().Metadata(), Factory: func() core.Protocol { return codesys.Default() }})
	// codesys-active: opt-in active probe (DefaultPort 0 / OptIn keeps it out
	// of the default read-only sweep; sends the channel-open PDU only when
	// named via --plugin codesys-active).
	core.Register(core.Plugin{PluginMetadata: codesys.DefaultActive().Metadata(), Factory: func() core.Protocol { return codesys.DefaultActive() }})
	// profinet-cm: opt-in (spec-grounded, not capture-validated).
	core.Register(core.Plugin{PluginMetadata: profinetcm.Default().Metadata(), Factory: func() core.Protocol { return profinetcm.Default() }})
	// tristation: opt-in (DefaultPort 0 / OptIn). A Triconex safety
	// controller is never touched by the default sweep.
	core.Register(core.Plugin{PluginMetadata: tristation.Default().Metadata(), Factory: func() core.Protocol { return tristation.Default() }})
	core.Register(core.Plugin{PluginMetadata: redlion.Default().Metadata(), Factory: func() core.Protocol { return redlion.Default() }})
	core.Register(core.Plugin{PluginMetadata: pcworx.Default().Metadata(), Factory: func() core.Protocol { return pcworx.Default() }})
	core.Register(core.Plugin{PluginMetadata: mms.Default().Metadata(), Factory: func() core.Protocol { return mms.Default() }})
	core.Register(core.Plugin{PluginMetadata: proconos.Default().Metadata(), Factory: func() core.Protocol { return proconos.Default() }})
	core.Register(core.Plugin{PluginMetadata: twincat.Default().Metadata(), Factory: func() core.Protocol { return twincat.Default() }})
	// vnc: opt-in (DefaultPort 0 / OptIn). Reads the RFB security types, sends
	// no credential (spec-grounded, not capture-validated).
	core.Register(core.Plugin{PluginMetadata: vnc.Default().Metadata(), Factory: func() core.Protocol { return vnc.Default() }})
}
