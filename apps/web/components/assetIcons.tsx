import { createElement } from "react";
import {
  AppWindow, Box, Cable, Clock, Cloud, Container, Cpu, Database, Factory, FileStack, Folder, Gauge,
  Globe, HardDrive, HelpCircle, Laptop, Layers, Mail, Monitor, MonitorSmartphone, Network, Phone,
  Printer, Router, ScrollText, Server, ServerCog, Shield, ShieldCheck, Smartphone, Split, Wifi,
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
  unknown: HelpCircle,
};

export function assetIcon(type: string): LucideIcon {
  return ICONS[type] ?? MonitorSmartphone;
}

/** The icon for an asset type, as an element. */
export function AssetTypeIcon({ type, size = 15, className }: { type: string; size?: number; className?: string }) {
  return createElement(assetIcon(type), { size, strokeWidth: 1.75, className, "aria-hidden": true });
}
