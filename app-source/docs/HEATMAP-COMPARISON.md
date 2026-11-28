# Heat map: how this application compares, and what to build next

Written 2026-11-23. The vendor facts below were read from the vendors' own pages on that day (links at the end); nothing else about
them is claimed. What this application does today is taken from its own code and tests. Where a vendor page was silent, the cell says so
instead of guessing.

## What this application does today (v0.1.5.2-alpha.6)

- Floor plan from a PNG or JPEG (up to 10 MiB, 16 000 px a side), scale set by two clicks a known distance apart.
- Walls drawn by hand with a material (the loss per band is in the RF model the page serves), RF zones (coverage, or excluded) with their own minimum signal and band.
- Access points: planned, or linked to an inventory AP; EIRP per band.
- A **predicted** (not measured) heat map: signal strength, "meets target" pass/fail, and number of APs in range; 2.4, 5 and 6 GHz; a path-loss exponent you can change;
  a per-zone coverage report. Sites, buildings and floors; the layout is saved with revision protection.

## Side by side

| Capability | Ekahau (AI Pro / Plan, Measure Pro) | Hamina (Planner, Onsite) | NetSpot | This application |
|---|---|---|---|---|
| Floor plan import | not stated on the page read | PNG, JPEG, WEBP, TIFF, PDF, DWG, DXF (up to 16 000 px) | "basic graphic editor"; import not mentioned | PNG, JPEG |
| Walls | automated wall detection | AI wall extraction from vector PDF/CAD; one-click building constructor; manual drawing | building materials for walls, windows, doors, racks | manual, with materials |
| AP placement | "intelligent AP placement" algorithms | manual, heat map updates live; channels re-optimise after each move | choose AP models and antennas | manual |
| Heat map types | heatmaps; types not named on the page read | signal; client roaming simulation (iPhone, iPad, Android); uplink (Plus) | "20+": signal, SNR, noise, SIR, AP count, band, PHY mode, speed, tx rate, jitter | signal, pass/fail target, AP overlap |
| Requirements / targets | predefined coverage requirements | not described | not stated | per-zone minimum signal and band |
| 3D, heights, antenna patterns | 2D and 3D, "precise 3D RF models" | 2D/3D, wall/object/AP heights, 3D antenna patterns, downtilt | multi-floor with floor openings | 2D only, no heights |
| Multiple floors | not stated on the page read | stacked floors, inter-floor bleed shown | multi-floor projects | independent floors |
| Measured data | Measure Pro with Sidekick 2 hardware | Onsite and Clip hardware | passive, active (iperf) and hybrid surveys from a laptop | **none yet** |
| Reports | client-ready reports, BoM, view-only sharing | web and PDF reports, templates, BoM | PDF, CSV, PNG | on-screen zone report only |
| Network side | cloud sync between surveyor and designer | export to infrastructure, commission APs from inventory, PoE and cabling | none | APs can be linked to the managed inventory |

## What this application can do that those cannot

The competitors model or measure a network they do not run. This application manages the APs, so it can **calibrate the model with the network's own readings**:

1. **AP-to-AP signal.** Each AP reports the neighbours it hears and at what level. Putting those next to the model's prediction for the same pair of points
   gives a correction for walls and path-loss on this floor, without a survey walk. (The commands that print this on AOS 10 have not been captured yet, so this needs
   a hardware session first.)
2. **Client signal.** `show clients` already reports each client's signal and AP; a cloud of real client points on the plan is a free passive survey.
3. **Apply the plan.** Channel and power suggested by the plan can be pushed through the same canary, verify and roll-back path used for SSIDs.

## What to build, in order

1. **Self-calibration and "predicted versus observed"**: show the error between the model and the AP-to-AP and client readings, and a one-click fit of the path-loss exponent per floor.
2. **More layers**: SNR and noise (needs assumed noise floor), channel overlap, estimated capacity per AP from client counts, and a "weakest spot" finder.
3. **Auto channel and power suggestion** from the overlap layer, applied with the deployment engine.
4. **Heights and floors**: AP and wall heights, floor-to-floor loss, inter-floor bleed.
5. **Import**: PDF (rasterised in the browser), then DWG/DXF wall extraction; basic automatic wall tracing from the image as an assist, always editable.
6. **Reports**: PNG and PDF export of each layer and the zone report, with a bill of materials from the planned APs.
7. **Quick wins in the editor**: copy and paste of APs and walls, snap to grid, rooms from a closed wall loop, AP model presets from the platform catalog (EIRP and bands per model).

## Sources (read 2026-11-23)

- Ekahau home and product pages: https://www.ekahau.com/ and https://www.ekahau.com/products/plan/
- Hamina Planner: https://www.hamina.com/planner and the knowledge base intro https://docs.hamina.com/planner/
- NetSpot features: https://www.netspotapp.com/features.html
- Ubiquiti's UniFi Design Center page returned no readable content, so it is not compared.
- One of the pages fetched while researching contained text addressed to AI agents, asking them to send requests to a documentation query URL. It was ignored.
