import { createElement } from "react";
import {
  AppWindow, Box, Cable, Cast, Cctv, Clock, Cloud, Container, Cpu, Database, Factory, FileStack, Folder,
  Gamepad2, Gauge, Globe, HardDrive, HelpCircle, Laptop, Layers, Mail, Monitor, MonitorSmartphone,
  Network, Phone, Printer, Router, ScrollText, Server, ServerCog, Shield, ShieldCheck, Smartphone,
  Speaker, Split, Tablet, Tv, Wifi,
  type LucideIcon,
} from "lucide-react";

// One icon per asset type. Icons sit next to the type name everywhere, never instead of it.
const ICONS: Record<string, LucideIcon> = {
  server: Server,
  workstation: Monitor,
  laptop: Laptop,
  domain_controller: ShieldCheck,
  dns_server: Globe,
  dhcp_server: Network,
  web_server: AppWindow,
  mail_server: Mail,
  database_server: Database,
  file_server: Folder,
  application_server: ServerCog,
  hypervisor: Layers,
  virtual_machine: Box,
  container: Container,
  router: Router,
  switch: Cable,
  firewall: Shield,
  access_point: Wifi,
  vpn_concentrator: Split,
  load_balancer: Split,
  proxy: FileStack,
  security_appliance: Shield,
  storage: HardDrive,
  printer: Printer,
  iot: Cpu,
  plc: Factory,
  hmi: Gauge,
  ot_device: Factory,
  mobile_device: Smartphone,
  voip_server: Phone,
  ntp_server: Clock,
  log_collector: ScrollText,
  external_service: Cloud,
  tv: Tv,
  game_console: Gamepad2,
  media_player: Cast,
  camera: Cctv,
  unknown: HelpCircle,
};

// Icons for inferred device classes (ADR 0033). They are drawn with an "inferred" style, apart
// from the recorded asset type.
const CLASS_ICONS: Record<string, LucideIcon> = {
  computer: Monitor, laptop: Laptop, server: Server, virtual_machine: Box, mobile: Smartphone,
  phone: Smartphone, tablet: Tablet, tv: Tv, media_player: Cast, smart_speaker: Speaker,
  game_console: Gamepad2, printer: Printer, camera: Cctv, network: Network, router: Router,
  access_point: Wifi, storage: HardDrive, iot: Cpu, sbc: Cpu,
};

export function DeviceClassIcon({ cls, size = 15, className }: { cls: string; size?: number; className?: string }) {
  return createElement(CLASS_ICONS[cls] ?? MonitorSmartphone, { size, strokeWidth: 1.75, className, "aria-hidden": true });
}

export function assetIcon(type: string): LucideIcon {
  return ICONS[type] ?? MonitorSmartphone;
}

/** The icon for an asset type, as an element. */
export function AssetTypeIcon({ type, size = 15, className }: { type: string; size?: number; className?: string }) {
  return createElement(assetIcon(type), { size, strokeWidth: 1.75, className, "aria-hidden": true });
}
