/** The places on the island. Each is one landmark, and every page of the dashboard is inside one of them. */

export interface Room { id: string; title: string; about: string }
export interface Spot { id: string; name: string; about: string; rooms: Room[] }

const HREF: Record<string, string> = { overview: "/", map: "/map", devices: "/devices", manager: "/manager", settings: "/settings", audit: "/audit", search: "/search", activity: "/activity", diagnostics: "/diagnostics", traffic: "/traffic", names: "/names", home: "/home", hardware: "/hardware", investigate: "/investigate", emergency: "/emergency", leaks: "/leaks", policies: "/policies", integrations: "/integrations", posture: "/posture" };
export const moduleHref = (id: string) => HREF[id] ?? `/m/${id}`;

const room = (id: string, title: string, about: string): Room => ({ id, title, about });

export const SPOTS: Spot[] = [
  { id: "network", name: "Network", about: "The radio mast. It listens to who your programs talk to. Around an island, every boat is one address.", rooms: [
    room("network", "Network Radar", "Every connection, with its address and port"), room("traffic", "Traffic Inspector", "How much data each device sent and received"),
    room("names", "DNS Intelligence", "Which names your computer looked up"), room("home", "Network Discovery", "Who else is on your home network"), room("map", "Live Map", "The earlier main screen, with everything at once")] },
  { id: "firewall", name: "Firewall", about: "The gate. It decides who may knock on your computers.", rooms: [
    room("firewall", "Firewall", "Block an address, a port or a program, and undo it"), room("emergency", "Emergency", "What to do first, and a switch that cuts off the internet")] },
  { id: "files", name: "Files", about: "The vault. It notices when files are made unreadable.", rooms: [
    room("files", "Ransomware and Files", "Which folders are watched"), room("vault", "Secure Vault", "An encrypted place for documents")] },
  { id: "presence", name: "You", about: "The lighthouse. It looks for signs that you are here, and that your phone is with you.", rooms: [
    room("presence", "Owner Presence", "Signs that you are the one using the phone"), room("antitheft", "Anti-Theft", "A guard for a phone that lies on a table"),
    room("sensors", "Sensor Fusion Studio", "What the sensors can tell, and what they add up to"), room("biometric", "Biometric Security Center", "Fingerprint and face, handled by the device alone"), room("leaks", "Leak Check", "Whether a password was stolen from a website"),
    room("wearable", "Smartwatch Integration", "What your watch can add")] },
  { id: "apps", name: "Programs", about: "The blocks of the city. What is installed, what runs and what starts by itself.", rooms: [
    room("windows", "Windows Security", "Programs, services, startup items and changes"), room("android", "Android Security", "The security of your phones"),
    room("apps", "Application Intelligence", "What runs, connects, starts by itself or uses the camera"), room("privacy", "Privacy Guard", "Who used the camera, the microphone and the location")] },
  { id: "threats", name: "Threats", about: "The watchtower. Fixed rules look for trouble and say what they saw.", rooms: [
    room("threats", "Threat Center", "Events to review, incidents and the rules"), room("posture", "Security Posture", "Which protections are on, and what is missing"), room("investigate", "Investigation Workspace", "One incident, with everything around it"), room("activity", "Live Activity", "What is being recorded, as it happens"), room("drill", "Attack Drill", "Harmless imitations of attacks, and what was missed"), room("forensics", "Digital Forensics", "Evidence, kept so that it can be checked later")] },
  { id: "analyst", name: "Analyst", about: "The observatory. It explains your records, and nothing changes before you agree.", rooms: [
    room("analyst", "AI Analyst", "Answers with the records behind them"), room("automation", "Automation Center", "Changes that wait for your decision"), room("policies", "Policy Editor", "What may be prepared or done for you"),
    room("reports", "Reports", "What happened in a period"), room("search", "Search", "Find a word in everything that was recorded")] },
  { id: "devices", name: "Devices", about: "The harbour office. Which devices belong to you, and how SENTINEL X is set up.", rooms: [
    room("devices", "Capability Center", "What each device can do, and what is missing"), room("hardware", "Hardware Intelligence", "What your computers are built from"), room("manager", "Device Manager", "Add a device or remove one"),
    room("settings", "Settings", "Privacy, history, sounds and sessions"), room("integrations", "Integrations", "Every outside service, and what it is sent"), room("audit", "Audit log", "Who did what, and when"),
    room("diagnostics", "Diagnostics", "Whether SENTINEL X itself works")] },
];

export const PAGES = [{ title: "Command Center", href: "/" }, ...SPOTS.flatMap((s) => s.rooms.map((r) => ({ title: r.title, href: moduleHref(r.id) })))];

/** The landmark that a page is in. */
export const spotOf = (path: string): Spot | undefined => {
  const clean = path.replace(/\/$/, "");
  return SPOTS.find((s) => s.rooms.some((r) => { const href = moduleHref(r.id); return clean === href || clean.startsWith(`${href}/`); }));
};
