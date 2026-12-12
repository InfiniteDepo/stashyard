# SPDX-License-Identifier: Apache-2.0
Feature: High availability
  Every node serves the same data: there is no node affinity.

  Scenario: an upload on node A is downloadable on node B
    Given a local generic repository "shared"
    When the administrator uploads "build/42.zip" with content "artifact 42" to "shared" on node 1
    Then downloading "build/42.zip" from "shared" on node 2 returns "artifact 42"

  Scenario: a delete on node B is seen on node A
    Given a local generic repository "shared"
    And the administrator uploaded "build/43.zip" to "shared"
    When the administrator deletes "build/43.zip" from "shared" on node 2
    Then "build/43.zip" does not exist in "shared" on node 1
