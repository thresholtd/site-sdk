# @thresho/site-sdk

Install the public authoring types:

```sh
npm install -D @thresho/site-sdk
```

Extend the package configuration in your workspace tsconfig.json:

```json
{"extends":"@thresho/site-sdk/tsconfig.json","include":["src/**/*.tsx"]}
```

Run TypeScript with no output. This package contains no JavaScript runtime, React dependency or install script.
It supports editor completion and local type checks. Source check, preview and submission still require sign-in to thresho.

Associate the manifest schema in your editor workspace settings:

```json
{"json.schemas":[{"fileMatch":["thresho.site.json"],"url":"./node_modules/@thresho/site-sdk/schema/manifest.schema.json"}]}
```

Do not add a $schema key to the manifest. The compiler refuses unknown manifest keys.

Import the named Catalog, Product, Cart, Checkout, Presentation, Assistant, Form, Collection and Content namespaces.
Use a component reference for Catalog.Products item, or supply authored children.
Local component props can use the exported SiteChild type through an inline type reference.

The Checkout namespace covers retail, ticket, class and pass, membership, program, deposit, gift card, donation, waitlist, retail-food and account flows and the Terms, Countdown, Upsell, Message and Tip blocks. Package metadata publishes `schemaVersion` and `schemaEndDate`; only registered components and props are admitted.

TypeScript checks admitted element names, ordinary prop names, literal enums, required props and declared child permissions.
The compiler also checks source syntax, literal values, route capabilities, ancestry, checkout composition, expanded child emptiness,
manifest cross-field predicates, uniqueness, bounds and runtime safety. A successful type check does not establish compiler acceptance.
Unknown hyphenated JSX attributes, JSX children attributes, spreads and structural excess-property cases can pass TypeScript and fail the compiler.
Content.Text collects and discards its authored children; put visible text in the named content field.
Empty fragments do not satisfy the compiler's Catalog.Products child requirement.
Presentation.Menu requires a label and accepts navigation children.

The vocabulary.json file records the shared compiler vocabulary and enforcement boundaries.
The diagnostics.json file contains the generated authoring diagnostic catalog:

```js
import catalog from "@thresho/site-sdk/diagnostics.json" with { type: "json" };
```

The catalog has formatVersion 2 and a diagnostics array. Each record contains code, family, severity, message, cause, fix, docsAnchor and docsUrl.
The authoring pack contains the same catalog bytes. Occurrence messages retain source-specific context; each code has one canonical documentation URL.
The future thresho CLI (#57) consumes this JSON export and the source-check code, message and docsUrl fields.
Source checks remain authenticated. The catalog contains no compiler runtime or tenant data.
Documentation URLs reserve the future diagnostic reference route; this package does not deploy the documentation pages.

Version 2.x targets package format 2. Additions require a minor release; type corrections require a patch release.
SDK 2.6.0 added the Collection components and the collection item route. SDK 2.6.1 adds field-limit guidance. SDK 2.7.0 adds compile-time accessibility diagnostics, localized skip links and targets compiler 12, keeping the portable eight-field uploaded-font declaration within source format 2. SDK 2.8.0 adds `Content.Link` and `Content.When`: content fields set `tel`, `mailto` and `https` link targets and hide empty rows on compiler 12. SDK 2.9.0 adds `Presentation.Menu`. SDK 2.10.0 adds `Assistant.Chat` for inert inline or floating site chat placement on compiler 12. SDK 2.11.0 adds `Catalog.Rail`, `Catalog.CategoryTiles` and `Product.Brand` to the catalog and product vocabulary on compiler 12. SDK 2.11.1 ships the Clothing store and Essentials examples in the authoring pack. SDK 2.12.0 adds the optional consent manifest member and consent banner diagnostics on compiler 12.
Uploaded declarations containing assetId or url must be updated. Builtin declarations and format 2 remain unchanged.
Other removal or narrowing requires a major format release.

The SDK and public authoring pack use the MIT licence. The thresho compiler and service runtime are separate products.

Uploaded TrueType fonts declare only slot, family (`uploaded`), name, sha256, weight, style, display (`swap`) and preload. Asset identities and delivery URLs belong to the workspace. Preserve the exact font bytes and declared digest when transferring source between sites.
