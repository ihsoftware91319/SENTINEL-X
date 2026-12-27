import { ModuleView } from "./view";

const PAGES = [
  "android", "windows", "network", "threats", "biometric", "sensors", "presence", "wearable",
  "antitheft", "apps", "firewall", "files", "privacy", "forensics", "drill", "vault", "analyst", "automation", "reports",
];

export const dynamicParams = false;
export const generateStaticParams = () => PAGES.map((module) => ({ module }));

export default async function Page({ params }: { params: Promise<{ module: string }> }) {
  return <ModuleView id={(await params).module} />;
}
