// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package graph

// GeoCountryProperty is the property name of the country a source states an
// IP address is in, as its ISO 3166-1 alpha-2 code: a geolocation database,
// a geolocation service, or the network owner's own geofeed. The property's
// source is the source that stated it, so an address carries one per source,
// and where they name different countries the sources disagree.
const GeoCountryProperty = "geo_country"

// GeofeedProperty is the property name of a geofeed's URL (RFC 8805): on an
// IP network registration, the feed its registry names for the network; on
// an IP address, the feed whose line stated its country.
const GeofeedProperty = "geofeed"
