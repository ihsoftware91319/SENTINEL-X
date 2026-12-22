import Link from "next/link";

export default function NotFound() {
  return (
    <div>
      <h1 className="text-2xl font-semibold">Page not found</h1>
      <p className="mt-2 text-soft">Nothing exists at this address. <Link href="/" className="text-accent underline">Go to the overview</Link></p>
    </div>
  );
}
