# Import guide (V1.4)

- The Import button accepts `.csv`, `.xls`, and `.xlsx` files. The first worksheet is used for Excel workbooks.
- Column matching is case-insensitive and ignores spaces, underscores, punctuation, and a UTF-8 BOM. It recognizes the module's exported field keys, common English display labels, and supported Chinese labels.
- Extra columns such as `PKID`, `ID`, `created_at`, and `updated_at` are ignored as metadata (a numeric `PKID` matching an existing record updates that record; otherwise the row is added as a new record).
- Unrecognized columns are ignored. At least one supported field must match the selected module.
- Empty rows are skipped. There is no preview/review step. The app reports added, updated, and skipped row totals when import completes.
- For HR imports by an administrator, choose the owning HR employee in the branded in-app dialog. HR users importing their own records are assigned automatically.
- Files are parsed in memory by the server and are not stored on Railway's filesystem. Maximum upload size is 15 MB.
- Confirmation dialogs (delete/revoke) use the branded centered modal, not browser-native `confirm()` or `prompt()` dialogs.

Railway will install the added `xlsx` dependency during the next deployment from `package.json`. Keep the existing PostgreSQL service, volume, and environment variables.
