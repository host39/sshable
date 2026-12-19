const path = {
  home: "/",
  newHost: "/hosts/new",
  host: "/hosts/:id",
  settings: "/settings",
  keys: "/keys",
  notFound: "*",
};

/** The edit page of host `id`. */
export function hostPath(id: string): string {
  return `/hosts/${encodeURIComponent(id)}`;
}

export default path;
