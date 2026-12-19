// Package zones groups findings by OT zone and rates each one against
// the zone's tolerable risk: risk = likelihood x consequence, both on a
// 1 to 5 scale, compared with a tolerable threshold the operator sets.
// It follows the zones-and-conduits way of partitioning a plant: the
// operator declares the zones (by CIDR), how bad a compromise of each
// would be, the security level the zone aims for, and the conduits that
// join zones. ElSereno supplies the likelihood from what it observed.
//
// It is a triage aid, not a risk assessment: likelihood here is read
// from the exposure score of one finding, and consequence is whatever
// the operator wrote in the file.
package zones
