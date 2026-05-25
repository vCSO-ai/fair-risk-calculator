"""FAIR (Factor Analysis of Information Risk) taxonomy tree."""


def fair_taxonomy():
    """Return the complete FAIR taxonomy as a nested structure.

    The FAIR model decomposes Risk into Loss Event Frequency (LEF)
    and Loss Magnitude (LM), each of which breaks down further.

    Returns:
        dict: Nested taxonomy tree with node descriptions.
    """
    return {
        "name": "Risk",
        "description": "Probable frequency and probable magnitude of future loss",
        "unit": "dollars/year",
        "children": [
            {
                "name": "Loss Event Frequency (LEF)",
                "description": "Probable frequency of a threat agent successfully acting against an asset",
                "unit": "events/year",
                "children": [
                    {
                        "name": "Threat Event Frequency (TEF)",
                        "description": "Probable frequency of a threat agent acting against an asset",
                        "unit": "events/year",
                        "children": [
                            {
                                "name": "Contact Frequency",
                                "description": "Probable frequency of a threat agent coming into contact with an asset",
                                "unit": "events/year",
                            },
                            {
                                "name": "Probability of Action",
                                "description": "Probability that a threat agent will act against an asset once contact occurs",
                                "unit": "probability (0-1)",
                            },
                        ],
                    },
                    {
                        "name": "Vulnerability (Vuln)",
                        "description": "Probability that a threat event becomes a loss event",
                        "unit": "probability (0-1)",
                        "children": [
                            {
                                "name": "Threat Capability (TCap)",
                                "description": "Probable level of force a threat agent can apply",
                                "unit": "percentage (0-100)",
                            },
                            {
                                "name": "Control Strength (CS)",
                                "description": "Strength of controls in resisting threat agent force",
                                "unit": "percentage (0-100)",
                            },
                        ],
                    },
                ],
            },
            {
                "name": "Loss Magnitude (LM)",
                "description": "Probable magnitude of primary and secondary loss from a loss event",
                "unit": "dollars",
                "children": [
                    {
                        "name": "Primary Loss",
                        "description": "Loss that directly results from the threat agent's action on the asset",
                        "unit": "dollars",
                        "children": [
                            {
                                "name": "Asset Loss",
                                "description": "Loss of value of the affected asset itself",
                                "unit": "dollars",
                            },
                            {
                                "name": "Operational Loss",
                                "description": "Expenses associated with managing the primary loss event",
                                "unit": "dollars",
                            },
                        ],
                    },
                    {
                        "name": "Secondary Loss",
                        "description": "Loss resulting from secondary stakeholder reactions to the primary loss event",
                        "unit": "dollars",
                        "children": [
                            {
                                "name": "Secondary Loss Event Frequency",
                                "description": "Probability that secondary stakeholders react negatively",
                                "unit": "probability (0-1)",
                            },
                            {
                                "name": "Secondary Loss Magnitude",
                                "description": "Magnitude of loss from secondary stakeholder reactions",
                                "unit": "dollars",
                                "children": [
                                    {
                                        "name": "Fines & Judgments",
                                        "description": "Regulatory fines, legal judgments, and settlements",
                                        "unit": "dollars",
                                    },
                                    {
                                        "name": "Reputation Damage",
                                        "description": "Loss of competitive advantage, customer churn",
                                        "unit": "dollars",
                                    },
                                ],
                            },
                        ],
                    },
                ],
            },
        ],
    }
