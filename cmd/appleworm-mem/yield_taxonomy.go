package main

const (
	feedbackActionTypeDiff         = "diff"
	feedbackActionTypeHarnessBuild = "harness-build"
	feedbackActionTypeMutation     = "mutation"
	feedbackActionTypePackage      = "package"
	feedbackActionTypeSourceReview = "source-review"
	feedbackActionTypeStaticAudit  = "static-audit"
	feedbackActionTypeTargetFlag   = "target-flag"
	feedbackActionTypeVerify       = "verify"
)

const (
	yieldQueueKindBonusMultiplier              = "bonus-multiplier"
	yieldQueueKindBootromPatternReplay         = "bootrom-pattern-replay"
	yieldQueueKindCapabilityOpportunity        = "capability-opportunity"
	yieldQueueKindChainAdmission               = "chain-admission"
	yieldQueueKindChainBridge                  = "chain-bridge"
	yieldQueueKindChainComponent               = "chain-component"
	yieldQueueKindChainCompose                 = "chain-compose"
	yieldQueueKindChainLaneCluster             = "chain-lane-cluster"
	yieldQueueKindChainSynthesis               = "chain-synthesis"
	yieldQueueKindChainUpgrade                 = "chain-upgrade"
	yieldQueueKindCombinedVicinity             = "combined-vicinity"
	yieldQueueKindConversionPressure           = "conversion-pressure"
	yieldQueueKindCVEMissReview                = "cve-miss-review"
	yieldQueueKindExplorationRecovery          = "exploration-recovery"
	yieldQueueKindFindingAudit                 = "finding-audit"
	yieldQueueKindFirmwareStaticLead           = "firmware-static-lead"
	yieldQueueKindGameKitXPCPathTraversal      = "gamekit-xpc-path-traversal"
	yieldQueueKindHardwareSynthesis            = "hardware-synthesis"
	yieldQueueKindHighRewardLead               = "high-reward-lead"
	yieldQueueKindHighRewardRecovery           = "high-reward-recovery"
	yieldQueueKindHighRewardRetackle           = "high-reward-retackle"
	yieldQueueKindImpactUpgrade                = "impact-upgrade"
	yieldQueueKindPackageBlocker               = "package-blocker"
	yieldQueueKindPackageQuarantine            = "package-quarantine"
	yieldQueueKindPackageReady                 = "package-ready"
	yieldQueueKindPackageRepair                = "package-repair"
	yieldQueueKindPackageUpgrade               = "package-upgrade"
	yieldQueueKindStaleStage                   = "stale-stage"
	yieldQueueKindStaticLead                   = "static-lead"
	yieldQueueKindTargetFlagUpgrade            = "target-flag-upgrade"
	yieldQueueKindVariantDiff                  = "variant-diff"
	yieldQueueKindVariantMap                   = "variant-map"
	yieldQueueKindVariantMissReview            = "variant-miss-review"
	yieldQueueKindVariantMutation              = "variant-mutation"
	yieldQueueKindVariantNeedsDiff             = "variant-needs-diff"
	yieldQueueKindVariantTriage                = "variant-triage"
	yieldQueueKindVariantTransactionalRollback = "variant-transactional-rollback"
	yieldQueueKindZeroClickScout               = "zero-click-scout"
)

func feedbackActionTypeIsRuntimeMutation(actionType string) bool {
	switch normalizeBountyAttemptState(actionType) {
	case "", feedbackActionTypeVerify, feedbackActionTypeMutation, feedbackActionTypeHarnessBuild:
		return true
	default:
		return false
	}
}

func feedbackActionTypeIsDataflowChecker(actionType string) bool {
	switch normalizeBountyAttemptState(actionType) {
	case feedbackActionTypeDiff, feedbackActionTypeStaticAudit, feedbackActionTypeSourceReview:
		return true
	default:
		return false
	}
}

func feedbackActionTypeIsReachabilityChecker(actionType string) bool {
	switch normalizeBountyAttemptState(actionType) {
	case feedbackActionTypeHarnessBuild, feedbackActionTypeVerify, feedbackActionTypeMutation, feedbackActionTypeTargetFlag:
		return true
	default:
		return false
	}
}
