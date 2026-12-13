# Import guide (V1.4)

- The Import button accepts `.csv`, `.xls`, and `.xlsx` files. The first worksheet is used for Excel workbooks.
- Column matching is case-insensitive and ignores spaces, underscores, punctuation, and a UTF-8 BOM. It recognizes the module's exported field keys, common English display labels, and supported Chinese labels.
- Extra columns such as `PKID`, `ID`, `created_at`, and `updated_at` are ignored as metadata (a numeric `PKID` matching an existing record updates that record; otherwise the row is added as a new record).
- Unrecognized columns are ignored. At least one supported field must match the selected module.
- Empty rows are skipped. There is no preview/review step. The app reports added, updated, and skipped row totals when import completes.
- Super Admin and Admin can import HR recruitment rows directly without creating HR login users first. Imported rows are stored as HR records visible to administrators. HR users importing their own records are assigned automatically. If a row has an Employee ID matching an existing HR record, that record is updated; otherwise it is added. The spreadsheet Name/title column populates the HR Name field.
- Files are parsed in memory by the server and are not stored on Railway's filesystem. Maximum upload size is 15 MB.
- Confirmation dialogs (delete/revoke) use the branded centered modal, not browser-native `confirm()` or `prompt()` dialogs.

Railway will install the added `xlsx` dependency during the next deployment from `package.json`. Keep the existing PostgreSQL service, volume, and environment variables.


## V1.6 import and data handling notes

- CSV, legacy XLS, and XLSX files are accepted by the import endpoint.
- CSV decoding checks UTF-8 first and falls back to GB18030 for common Chinese Windows CSV exports.
- Date fields are normalized to `YYYY-MM-DD` before saving and converted back to valid date-input values when editing.
- HR imports can be shared directly by selecting the imported HR profile record; an HR system login is not required for that profile-specific link.
- List pages show 20 records per page. Resources, Work Numbers, and Device Lookup support direct status changes and bulk changes for the current page.
- Chinese, English, and Burmese language selections are available in the interface. Text that is not included in the translation dictionary remains in its source language.
