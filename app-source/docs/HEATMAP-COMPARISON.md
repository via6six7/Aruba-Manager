# Heat map: how this application compares, and what to build next

Written 2026-11-23, updated for v0.1.5.2-alpha.9. The vendor facts below were read from the vendors' own pages on that day (links at the end); nothing else about
them is claimed. What this application does today is taken from its own code and tests. Where a vendor page was silent, the cell says so
instead of guessing.

## What this application does today (v0.1.5.2-alpha.11)

- Floor plan from a PNG or JPEG (up to 10 MiB, 16 000 px a side), scale set by two clicks a known distance apart.
- Walls drawn by hand with a material (loss per band in the RF model the page serves), RF zones (coverage, or excluded) with their own minimum signal and band; snap to grid, copy and paste.
- Access points: planned, or linked to an inventory AP; EIRP per band, an optional mounting height, a planned channel per radio.
- **Access point models with an icon per kind of unit** (alpha.11): choose a model from the platform catalog (97 models) and the AP is drawn with the picture of its kind of unit (ceiling, wall plate, remote, outdoor, rugged, hazardous-location, bridge), in the plan, the exported picture and the report; the model also sets the bands a new AP starts with. The pictures are simple drawings, not Aruba's artwork.
- A **predicted** (not measured) heat map: signal strength, "meets target" pass/fail, APs in range, **signal-to-noise** (assumed noise floor) and **co-channel interference (SINR)**;
  2.4, 5 and 6 GHz; a path-loss exponent you can change; a per-zone coverage report; the five weakest places on request.
- **Channel plan suggestion** (greedy plus improvement, checked against exhaustive search on small cases), applied only when you press Apply.
- **Measurements and calibration**: record real readings with the Measure tool; Calibrate fits the path-loss exponent (optionally with an offset) and reports the error before and after.
- **Reports**: a PNG of the floor and a self-contained HTML report (picture, coverage figures, weakest places, access points, bill of materials, assumptions, measurements) that prints to PDF.
- Sites, buildings and floors; the layout (including channels, heights and measurements) is saved with revision protection.

## Side by side

| Capability | Ekahau (AI Pro / Plan, Measure Pro) | Hamina (Planner, Onsite) | NetSpot | This application |
|---|---|---|---|---|
| Floor plan import | not stated on the page read | PNG, JPEG, WEBP, TIFF, PDF, DWG, DXF (up to 16 000 px) | "basic graphic editor"; import not mentioned | PNG, JPEG |
| Walls | automated wall detection | AI wall extraction from vector PDF/CAD; one-click building constructor; manual drawing | building materials for walls, windows, doors, racks | manual, with materials |
| AP placement | "intelligent AP placement" algorithms | manual, heat map updates live; channels re-optimise after each move | choose AP models and antennas | manual; **channel plan suggestion**; **AP model with an icon per kind of unit** |
| Heat map types | heatmaps; types not named on the page read | signal; client roaming simulation; uplink (Plus) | "20+": signal, SNR, noise, SIR, AP count, band, PHY mode, speed, tx rate, jitter | signal, pass/fail target, AP overlap, **SNR, co-channel SINR**, weakest places |
| Requirements / targets | predefined coverage requirements | not described | not stated | per-zone minimum signal and band |
| 3D, heights, antenna patterns | 2D and 3D, "precise 3D RF models" | 2D/3D, wall/object/AP heights, 3D antenna patterns, downtilt | multi-floor with floor openings | 2D; **AP mounting height** in the distance; no antenna patterns |
| Multiple floors | not stated on the page read | stacked floors, inter-floor bleed shown | multi-floor projects | independent floors |
| Measured data | Measure Pro with Sidekick 2 hardware | Onsite and Clip hardware | passive, active (iperf) and hybrid surveys from a laptop | **typed-in readings** with calibration; no survey hardware |
| Reports | client-ready reports, BoM, view-only sharing | web and PDF reports, templates, BoM | PDF, CSV, PNG | **PNG and HTML (prints to PDF) with BoM, assumptions and measurements** |
| Network side | cloud sync between surveyor and designer | export to infrastructure, commission APs from inventory, PoE and cabling | none | APs can be linked to the managed inventory |

## What this application can do that those cannot

The competitors model or measure a network they do not run. This application manages the APs, so it can **calibrate the model with the network's own readings**:

1. **AP-to-AP signal.** Each AP reports the neighbours it hears and at what level. Putting those next to the model's prediction for the same pair of points
   gives a correction for walls and path-loss on this floor, without a survey walk. (The commands that print this on AOS 10 have not been captured yet, so this needs
   a hardware session first.)
2. **Client signal.** `show clients` already reports each client's signal and AP; a cloud of real client points on the plan is a free passive survey.
3. **Apply the plan.** Channel and power suggested by the plan can be pushed through the same canary, verify and roll-back path used for SSIDs.

## What was built in alpha.9, and what is still open

Done: calibration from typed-in measurements with the error shown per point and a one-click fit of the exponent (items 1 and part of 2 below); SNR and interference layers and a weakest-spot
finder (2); a channel suggestion (3, power suggestion not built); mounting heights in the distance (4, floor-to-floor loss and inter-floor bleed not built); PNG and HTML reports with a bill of
materials (6); snap to grid, copy and paste (7, rooms from a closed loop and AP model presets not built).

Still open, in this order:

1. **Calibration from the network's own readings**: AP-to-AP signal and client signal need commands whose output has not been captured (`show clients` signal units are unconfirmed, and the AP-to-AP command on AOS 10 has not been captured), so only typed-in measurements calibrate today.
2. **Capacity layer** from client counts; **power suggestion** from the overlap layer; applying channel and power to the APs through the settings engine.
3. **Floors**: floor-to-floor loss and inter-floor bleed.
4. **Import**: PDF (rasterised in the browser), then DWG/DXF wall extraction; automatic wall tracing as an editable assist.
5. **Editor**: rooms from a closed wall loop, AP model presets from the platform catalog.

## Sources (read 2026-11-23)

- Ekahau home and product pages: https://www.ekahau.com/ and https://www.ekahau.com/products/plan/
- Hamina Planner: https://www.hamina.com/planner and the knowledge base intro https://docs.hamina.com/planner/
- NetSpot features: https://www.netspotapp.com/features.html
- Ubiquiti's UniFi Design Center page returned no readable content, so it is not compared.
- One of the pages fetched while researching contained text addressed to AI agents, asking them to send requests to a documentation query URL. It was ignored.
