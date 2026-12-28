# Concrete cube breaking log

A single-page web app for logging concrete cube breaking tests: one table per test date, with sampling date, due age (7 or 28 days), REF, mixing plant, strength, load, customer and any extra columns you add. One button exports everything to Excel (.xlsx).

- No build step and no server: `index.html` is the whole app.
- Data is saved in the browser (localStorage) on the device you use.
- Fixed Type column (Cylinders, Cubes, Soil, Aggregate, Steel, Asphalt).
- Columns you add appear in every date table.
- Each column has an Excel show/hide toggle.
- The mixing plant list can be edited from the page.
- Save the current log as a named order, start a new one, and find saved orders on the history page (search, double-click to preview, open to edit, Excel per order).
- Select several saved orders and compare them: samples are matched by REF + age + type, and the load difference (%) and field mismatches are shown.

## Deploy on Vercel

Import this repository in Vercel ("Add New → Project"), keep the framework preset as **Other**, and deploy. No build command or output directory is needed.
