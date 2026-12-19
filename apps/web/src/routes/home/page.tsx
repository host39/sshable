import { PageTitle } from "@web/components/Layout/PageTitle";

const HomePage = () => {
  return (
    <section aria-labelledby="hosts-heading" className="flex flex-col gap-4">
      <PageTitle />
      <h1 id="hosts-heading" className="text-lg font-semibold">
        Hosts
      </h1>
      <ul aria-label="Hosts" className="host-list">
        <li className="px-4 py-8 text-center text-sm text-gray-500">No Hosts Yet</li>
      </ul>
    </section>
  );
};

export default HomePage;
