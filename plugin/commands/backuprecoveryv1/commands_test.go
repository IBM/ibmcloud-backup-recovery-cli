/**
 * (C) Copyright IBM Corp. 2026.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package backuprecoveryv1_test

import (
	. "github.com/onsi/ginkgo"
	. "github.com/onsi/gomega"
	"github.com/spf13/cobra"
	"ibmcloud-backup-recovery-cli/plugin/commands/backuprecoveryv1"
	"ibmcloud-backup-recovery-cli/testing_utilities"
	"os"
)

var positiveFakeUtils = testing_utilities.NewPositiveTestUtilities()
var negativeFakeUtils = testing_utilities.NewNegativeTestUtilities()

var _ = BeforeSuite(func() {
	// create a temp mock directory
	defer GinkgoRecover()
	dirErr := os.Mkdir("tempdir", 0755)
	if dirErr != nil {
		Fail(dirErr.Error())
	}

	// Create mock files for testing binary parameters.
	message := []byte(testing_utilities.MockFileContents)
	fileErr := os.WriteFile("tempdir/test-file.txt", message, 0644)
	if fileErr != nil {
		Fail(fileErr.Error())
	}

	fileErr = os.WriteFile("tempdir/test-file-2.txt", message, 0644)
	if fileErr != nil {
		Fail(fileErr.Error())
	}
})

// cleanup mock files
var _ = AfterSuite(func() {
	defer GinkgoRecover()
	err := os.RemoveAll("tempdir")
	if err != nil {
		Fail(err.Error())
	}
})

// Test suite
var _ = Describe("BackupRecoveryV1", func() {
	// ensure the service instance is newly created during each test
	BeforeEach(func() {
	  backuprecoveryv1.ServiceInstance = nil
	})

	Describe("ListProtectionSources", func() {
		// put together mock arguments
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		ExcludeOffice365Types := `--exclude-office365-types=kDomain,kOutlook,kMailbox,kUsers,kUser,kGroups,kGroup,kSites,kSite`
		GetTeamsChannels := `--get-teams-channels=true`
		AfterCursorEntityID := `--after-cursor-entity-id=26`
		BeforeCursorEntityID := `--before-cursor-entity-id=26`
		NodeID := `--node-id=26`
		PageSize := `--page-size=26`
		HasValidMailbox := `--has-valid-mailbox=true`
		HasValidOnedrive := `--has-valid-onedrive=true`
		IsSecurityGroup := `--is-security-group=true`
		ID := `--id=26`
		NumLevels := `--num-levels=72.5`
		ExcludeTypes := `--exclude-types=kVCenter,kFolder,kDatacenter,kComputeResource,kClusterComputeResource,kResourcePool,kDatastore,kHostSystem,kVirtualMachine,kVirtualApp,kStandaloneHost,kStoragePod,kNetwork,kDistributedVirtualPortgroup,kTagCategory,kTag`
		ExcludeAwsTypes := `--exclude-aws-types=kEC2Instance,kRDSInstance,kAuroraCluster,kS3Bucket,kTag,kRDSTag,kAuroraTag,kS3Tag`
		ExcludeKubernetesTypes := `--exclude-kubernetes-types=kService`
		IncludeDatastores := `--include-datastores=true`
		IncludeNetworks := `--include-networks=true`
		IncludeVMFolders := `--include-vm-folders=true`
		IncludeSfdcFields := `--include-sfdc-fields=true`
		IncludeSystemVApps := `--include-system-v-apps=true`
		Environments := `--environments=kVMware,kHyperV,kSQL,kView,kPuppeteer,kPhysical,kPure,kNimble,kAzure,kNetapp,kAgent,kGenericNas,kAcropolis,kPhysicalFiles,kIsilon,kGPFS,kKVM,kAWS,kExchange,kHyperVVSS,kOracle,kGCP,kFlashBlade,kAWSNative,kO365,kO365Outlook,kHyperFlex,kGCPNative,kAzureNative,kKubernetes,kElastifile,kAD,kRDSSnapshotManager,kCassandra,kMongoDB,kCouchbase,kHdfs,kHBase,kUDA,KSfdc,kAwsS3`
		Environment := `--environment=kPhysical`
		IncludeEntityPermissionInfo := `--include-entity-permission-info=true`
		Sids := `--sids=sid1`
		IncludeSourceCredentials := `--include-source-credentials=true`
		EncryptionKey := `--encryption-key=encryptionKey`
		IncludeObjectProtectionInfo := `--include-object-protection-info=true`
		PruneNonCriticalInfo := `--prune-non-critical-info=true`
		PruneAggregationInfo := `--prune-aggregation-info=true`
		RequestInitiatorType := `--request-initiator-type=requestInitiatorType`
		UseCachedData := `--use-cached-data=true`
		AllUnderHierarchy := `--all-under-hierarchy=true`

		args := []string{
			XIBMTenantID,
			ExcludeOffice365Types,
			GetTeamsChannels,
			AfterCursorEntityID,
			BeforeCursorEntityID,
			NodeID,
			PageSize,
			HasValidMailbox,
			HasValidOnedrive,
			IsSecurityGroup,
			ID,
			NumLevels,
			ExcludeTypes,
			ExcludeAwsTypes,
			ExcludeKubernetesTypes,
			IncludeDatastores,
			IncludeNetworks,
			IncludeVMFolders,
			IncludeSfdcFields,
			IncludeSystemVApps,
			Environments,
			Environment,
			IncludeEntityPermissionInfo,
			Sids,
			IncludeSourceCredentials,
			EncryptionKey,
			IncludeObjectProtectionInfo,
			PruneNonCriticalInfo,
			PruneAggregationInfo,
			RequestInitiatorType,
			UseCachedData,
			AllUnderHierarchy,
		}

		It("Puts together ListProtectionSources options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewListProtectionSourcesCommandRunner(positiveFakeUtils, ListProtectionSourcesMockSender{})
			command := backuprecoveryv1.GetListProtectionSourcesCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for ListProtectionSources", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewListProtectionSourcesCommandRunner(negativeFakeUtils, ListProtectionSourcesErrorSender{})
			command := backuprecoveryv1.GetListProtectionSourcesCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("ListProtectionSourcesRegistrationInfo", func() {
		// put together mock arguments
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		Environments := `--environments=kVMware,kSQL,kView,kPuppeteer,kPhysical,kPure,kNetapp,kGenericNas,kHyperV,kAcropolis,kAzure,kPhysicalFiles,kIsilon,kGPFS,kKVM,kAWS,kExchange,kHyperVVSS,kOracle,kGCP,kFlashBlade,kAWSNative,kVCD,kO365,kO365Outlook,kHyperFlex,kGCPNative,kKubernetes,kCassandra,kMongoDB,kCouchbase,kHdfs,kHive,kHBase,kUDA,kAwsS3`
		Ids := `--ids=26,27`
		IncludeEntityPermissionInfo := `--include-entity-permission-info=true`
		Sids := `--sids=testString,anotherTestString`
		IncludeSourceCredentials := `--include-source-credentials=true`
		EncryptionKey := `--encryption-key=testString`
		IncludeApplicationsTreeInfo := `--include-applications-tree-info=true`
		PruneNonCriticalInfo := `--prune-non-critical-info=true`
		RequestInitiatorType := `--request-initiator-type=testString`
		UseCachedData := `--use-cached-data=true`
		IncludeExternalMetadata := `--include-external-metadata=true`
		MaintenanceStatus := `--maintenance-status=UnderMaintenance`
		TenantIds := `--tenant-ids=testString,anotherTestString`
		AllUnderHierarchy := `--all-under-hierarchy=true`

		args := []string{
			XIBMTenantID,
			Environments,
			Ids,
			IncludeEntityPermissionInfo,
			Sids,
			IncludeSourceCredentials,
			EncryptionKey,
			IncludeApplicationsTreeInfo,
			PruneNonCriticalInfo,
			RequestInitiatorType,
			UseCachedData,
			IncludeExternalMetadata,
			MaintenanceStatus,
			TenantIds,
			AllUnderHierarchy,
		}

		It("Puts together ListProtectionSourcesRegistrationInfo options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewListProtectionSourcesRegistrationInfoCommandRunner(positiveFakeUtils, ListProtectionSourcesRegistrationInfoMockSender{})
			command := backuprecoveryv1.GetListProtectionSourcesRegistrationInfoCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for ListProtectionSourcesRegistrationInfo", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewListProtectionSourcesRegistrationInfoCommandRunner(negativeFakeUtils, ListProtectionSourcesRegistrationInfoErrorSender{})
			command := backuprecoveryv1.GetListProtectionSourcesRegistrationInfoCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("GetSourceRegistrations", func() {
		// put together mock arguments
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		Ids := `--ids=38,39`
		IncludeSourceCredentials := `--include-source-credentials=true`
		EncryptionKey := `--encryption-key=encryptionKey`
		UseCachedData := `--use-cached-data=true`
		IncludeExternalMetadata := `--include-external-metadata=true`
		IgnoreTenantMigrationInProgressCheck := `--ignore-tenant-migration-in-progress-check=true`

		args := []string{
			XIBMTenantID,
			Ids,
			IncludeSourceCredentials,
			EncryptionKey,
			UseCachedData,
			IncludeExternalMetadata,
			IgnoreTenantMigrationInProgressCheck,
		}

		It("Puts together GetSourceRegistrations options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetSourceRegistrationsCommandRunner(positiveFakeUtils, GetSourceRegistrationsMockSender{})
			command := backuprecoveryv1.GetGetSourceRegistrationsCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for GetSourceRegistrations", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetSourceRegistrationsCommandRunner(negativeFakeUtils, GetSourceRegistrationsErrorSender{})
			command := backuprecoveryv1.GetGetSourceRegistrationsCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("RegisterProtectionSource", func() {
		// put together mock arguments
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		Environment := `--environment=kPhysical`
		Name := `--name=register-protection-source`
		IsInternalEncrypted := `--is-internal-encrypted=true`
		EncryptionKey := `--encryption-key=encryptionKey`
		ConnectionID := `--connection-id=26`
		Connections := `--connections=[{"connectionId": 26, "entityId": 26, "connectorGroupId": 26, "dataSourceConnectionId": "DatasourceConnectionId"}]`
		ConnectorGroupID := `--connector-group-id=26`
		AdvancedConfigs := `--advanced-configs=[{"key": "configKey", "value": "configValue"}]`
		DataSourceConnectionID := `--data-source-connection-id=DatasourceConnectionId`
		KubernetesParams := `--kubernetes-params={"autoProtectConfig": {"errorMessage": "testString", "isDefaultAutoProtected": true, "policyId": "testString", "protectionGroupId": "testString", "storageDomainId": 26}, "clientPrivateKey": "testString", "cohesityDataprotectPluginImageLocation": "testString", "dataMoverImageLocation": "testString", "datamoverHostportNumber": 38, "datamoverServiceType": "kNodePort", "defaultVlanParams": {"disableVlan": true, "interfaceName": "testString", "vlanId": 38}, "endpoint": "testString", "initContainerImageLocation": "testString", "kubernetesDistribution": "kOpenshift", "kubernetesType": "kCluster", "priorityClassName": "testString", "registryBaseUrl": "testString", "resourceAnnotations": [{"key": "testString", "value": "testString"}], "resourceLabels": [{"key": "testString", "value": "testString"}], "sanFields": ["testString","anotherTestString"], "serviceAnnotations": [{"key": "testString", "value": "testString"}], "upgradeMode": "kManual", "veleroAwsPluginImageLocation": "testString", "veleroImageLocation": "testString", "veleroOpenshiftPluginImageLocation": "testString", "vlanInfoVec": [{"serviceAnnotations": [{"key": "testString", "value": "testString"}], "vlanParams": {"disableVlan": true, "interfaceName": "testString", "vlanId": 38}}]}`
		PhysicalParams := `--physical-params={"endpoint": "xxx.xx.xx.xx", "forceRegister": true, "hostType": "kLinux", "physicalType": "kGroup", "applications": ["kSQL","kOracle"]}`
		Db2Params := `--db2-params={"hostOsType": "kLinux"}`
		SapHanaParams := `--sap-hana-params={"backintProtocolVersion": "1.0", "hosts": ["testString","anotherTestString"], "scriptDir": "testString", "sourceName": "testString"}`

		args := []string{
			XIBMTenantID,
			Environment,
			Name,
			IsInternalEncrypted,
			EncryptionKey,
			ConnectionID,
			Connections,
			ConnectorGroupID,
			AdvancedConfigs,
			DataSourceConnectionID,
			KubernetesParams,
			PhysicalParams,
			Db2Params,
			SapHanaParams,
		}

		It("Puts together RegisterProtectionSource options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewRegisterProtectionSourceCommandRunner(positiveFakeUtils, RegisterProtectionSourceMockSender{})
			command := backuprecoveryv1.GetRegisterProtectionSourceCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Reads JSON strings from a file when argument starts with @ symbol", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewRegisterProtectionSourceCommandRunner(positiveFakeUtils, RegisterProtectionSourceMockSender{})
			command := backuprecoveryv1.GetRegisterProtectionSourceCommand(runner)

			// Set up files for all arguments that support reading a JSON string from a file.
			defer GinkgoRecover()
			ConnectionsContents := []byte(`[{"connectionId": 26, "entityId": 26, "connectorGroupId": 26, "dataSourceConnectionId": "DatasourceConnectionId"}]`)
			ConnectionsFileErr := os.WriteFile("tempdir/connections.json", ConnectionsContents, 0644)
			if ConnectionsFileErr != nil {
				Fail(ConnectionsFileErr.Error())
			}
			AdvancedConfigsContents := []byte(`[{"key": "configKey", "value": "configValue"}]`)
			AdvancedConfigsFileErr := os.WriteFile("tempdir/advanced-configs.json", AdvancedConfigsContents, 0644)
			if AdvancedConfigsFileErr != nil {
				Fail(AdvancedConfigsFileErr.Error())
			}
			KubernetesParamsContents := []byte(`{"autoProtectConfig": {"errorMessage": "testString", "isDefaultAutoProtected": true, "policyId": "testString", "protectionGroupId": "testString", "storageDomainId": 26}, "clientPrivateKey": "testString", "cohesityDataprotectPluginImageLocation": "testString", "dataMoverImageLocation": "testString", "datamoverHostportNumber": 38, "datamoverServiceType": "kNodePort", "defaultVlanParams": {"disableVlan": true, "interfaceName": "testString", "vlanId": 38}, "endpoint": "testString", "initContainerImageLocation": "testString", "kubernetesDistribution": "kOpenshift", "kubernetesType": "kCluster", "priorityClassName": "testString", "registryBaseUrl": "testString", "resourceAnnotations": [{"key": "testString", "value": "testString"}], "resourceLabels": [{"key": "testString", "value": "testString"}], "sanFields": ["testString","anotherTestString"], "serviceAnnotations": [{"key": "testString", "value": "testString"}], "upgradeMode": "kManual", "veleroAwsPluginImageLocation": "testString", "veleroImageLocation": "testString", "veleroOpenshiftPluginImageLocation": "testString", "vlanInfoVec": [{"serviceAnnotations": [{"key": "testString", "value": "testString"}], "vlanParams": {"disableVlan": true, "interfaceName": "testString", "vlanId": 38}}]}`)
			KubernetesParamsFileErr := os.WriteFile("tempdir/kubernetes-params.json", KubernetesParamsContents, 0644)
			if KubernetesParamsFileErr != nil {
				Fail(KubernetesParamsFileErr.Error())
			}
			PhysicalParamsContents := []byte(`{"endpoint": "xxx.xx.xx.xx", "forceRegister": true, "hostType": "kLinux", "physicalType": "kGroup", "applications": ["kSQL","kOracle"]}`)
			PhysicalParamsFileErr := os.WriteFile("tempdir/physical-params.json", PhysicalParamsContents, 0644)
			if PhysicalParamsFileErr != nil {
				Fail(PhysicalParamsFileErr.Error())
			}
			Db2ParamsContents := []byte(`{"hostOsType": "kLinux"}`)
			Db2ParamsFileErr := os.WriteFile("tempdir/db2-params.json", Db2ParamsContents, 0644)
			if Db2ParamsFileErr != nil {
				Fail(Db2ParamsFileErr.Error())
			}
			SapHanaParamsContents := []byte(`{"backintProtocolVersion": "1.0", "hosts": ["testString","anotherTestString"], "scriptDir": "testString", "sourceName": "testString"}`)
			SapHanaParamsFileErr := os.WriteFile("tempdir/sap-hana-params.json", SapHanaParamsContents, 0644)
			if SapHanaParamsFileErr != nil {
				Fail(SapHanaParamsFileErr.Error())
			}

			XIBMTenantID := `--xibm-tenant-id=tenantId`
			Environment := `--environment=kPhysical`
			Name := `--name=register-protection-source`
			IsInternalEncrypted := `--is-internal-encrypted=true`
			EncryptionKey := `--encryption-key=encryptionKey`
			ConnectionID := `--connection-id=26`
			Connections := `--connections=@tempdir/connections.json`
			ConnectorGroupID := `--connector-group-id=26`
			AdvancedConfigs := `--advanced-configs=@tempdir/advanced-configs.json`
			DataSourceConnectionID := `--data-source-connection-id=DatasourceConnectionId`
			KubernetesParams := `--kubernetes-params=@tempdir/kubernetes-params.json`
			PhysicalParams := `--physical-params=@tempdir/physical-params.json`
			Db2Params := `--db2-params=@tempdir/db2-params.json`
			SapHanaParams := `--sap-hana-params=@tempdir/sap-hana-params.json`

			argsWithFiles := []string{
				XIBMTenantID,
				Environment,
				Name,
				IsInternalEncrypted,
				EncryptionKey,
				ConnectionID,
				Connections,
				ConnectorGroupID,
				AdvancedConfigs,
				DataSourceConnectionID,
				KubernetesParams,
				PhysicalParams,
				Db2Params,
				SapHanaParams,
			}
			command.SetArgs(argsWithFiles)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for RegisterProtectionSource", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewRegisterProtectionSourceCommandRunner(negativeFakeUtils, RegisterProtectionSourceErrorSender{})
			command := backuprecoveryv1.GetRegisterProtectionSourceCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("GetProtectionSourceRegistration", func() {
		// put together mock arguments
		ID := `--id=26`
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		RequestInitiatorType := `--request-initiator-type=UIUser`

		args := []string{
			ID,
			XIBMTenantID,
			RequestInitiatorType,
		}

		It("Puts together GetProtectionSourceRegistration options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetProtectionSourceRegistrationCommandRunner(positiveFakeUtils, GetProtectionSourceRegistrationMockSender{})
			command := backuprecoveryv1.GetGetProtectionSourceRegistrationCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for GetProtectionSourceRegistration", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetProtectionSourceRegistrationCommandRunner(negativeFakeUtils, GetProtectionSourceRegistrationErrorSender{})
			command := backuprecoveryv1.GetGetProtectionSourceRegistrationCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("UpdateProtectionSourceRegistration", func() {
		// put together mock arguments
		ID := `--id=26`
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		Environment := `--environment=kPhysical`
		Name := `--name=update-protection-source`
		IsInternalEncrypted := `--is-internal-encrypted=true`
		EncryptionKey := `--encryption-key=encryptionKey`
		ConnectionID := `--connection-id=26`
		Connections := `--connections=[{"connectionId": 26, "entityId": 26, "connectorGroupId": 26, "dataSourceConnectionId": "DatasourceConnectionId"}]`
		ConnectorGroupID := `--connector-group-id=26`
		AdvancedConfigs := `--advanced-configs=[{"key": "configKey", "value": "configValue"}]`
		DataSourceConnectionID := `--data-source-connection-id=DatasourceConnectionId`
		LastModifiedTimestampUsecs := `--last-modified-timestamp-usecs=26`
		Db2Params := `--db2-params={"hostOsType": "kLinux"}`
		SapHanaParams := `--sap-hana-params={"backintProtocolVersion": "1.0", "hosts": ["testString","anotherTestString"], "scriptDir": "testString", "sourceName": "testString"}`
		PhysicalParams := `--physical-params={"endpoint": "xxx.xx.xx.xx", "forceRegister": true, "hostType": "kLinux", "physicalType": "kGroup", "applications": ["kSQL","kOracle"]}`
		KubernetesParams := `--kubernetes-params={"autoProtectConfig": {"errorMessage": "testString", "isDefaultAutoProtected": true, "policyId": "testString", "protectionGroupId": "testString", "storageDomainId": 26}, "clientPrivateKey": "testString", "cohesityDataprotectPluginImageLocation": "testString", "dataMoverImageLocation": "testString", "datamoverHostportNumber": 38, "datamoverServiceType": "kNodePort", "defaultVlanParams": {"disableVlan": true, "interfaceName": "testString", "vlanId": 38}, "endpoint": "testString", "initContainerImageLocation": "testString", "kubernetesDistribution": "kOpenshift", "kubernetesType": "kCluster", "priorityClassName": "testString", "registryBaseUrl": "testString", "resourceAnnotations": [{"key": "testString", "value": "testString"}], "resourceLabels": [{"key": "testString", "value": "testString"}], "sanFields": ["testString","anotherTestString"], "serviceAnnotations": [{"key": "testString", "value": "testString"}], "upgradeMode": "kManual", "veleroAwsPluginImageLocation": "testString", "veleroImageLocation": "testString", "veleroOpenshiftPluginImageLocation": "testString", "vlanInfoVec": [{"serviceAnnotations": [{"key": "testString", "value": "testString"}], "vlanParams": {"disableVlan": true, "interfaceName": "testString", "vlanId": 38}}]}`

		args := []string{
			ID,
			XIBMTenantID,
			Environment,
			Name,
			IsInternalEncrypted,
			EncryptionKey,
			ConnectionID,
			Connections,
			ConnectorGroupID,
			AdvancedConfigs,
			DataSourceConnectionID,
			LastModifiedTimestampUsecs,
			Db2Params,
			SapHanaParams,
			PhysicalParams,
			KubernetesParams,
		}

		It("Puts together UpdateProtectionSourceRegistration options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewUpdateProtectionSourceRegistrationCommandRunner(positiveFakeUtils, UpdateProtectionSourceRegistrationMockSender{})
			command := backuprecoveryv1.GetUpdateProtectionSourceRegistrationCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Reads JSON strings from a file when argument starts with @ symbol", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewUpdateProtectionSourceRegistrationCommandRunner(positiveFakeUtils, UpdateProtectionSourceRegistrationMockSender{})
			command := backuprecoveryv1.GetUpdateProtectionSourceRegistrationCommand(runner)

			// Set up files for all arguments that support reading a JSON string from a file.
			defer GinkgoRecover()
			ConnectionsContents := []byte(`[{"connectionId": 26, "entityId": 26, "connectorGroupId": 26, "dataSourceConnectionId": "DatasourceConnectionId"}]`)
			ConnectionsFileErr := os.WriteFile("tempdir/connections.json", ConnectionsContents, 0644)
			if ConnectionsFileErr != nil {
				Fail(ConnectionsFileErr.Error())
			}
			AdvancedConfigsContents := []byte(`[{"key": "configKey", "value": "configValue"}]`)
			AdvancedConfigsFileErr := os.WriteFile("tempdir/advanced-configs.json", AdvancedConfigsContents, 0644)
			if AdvancedConfigsFileErr != nil {
				Fail(AdvancedConfigsFileErr.Error())
			}
			Db2ParamsContents := []byte(`{"hostOsType": "kLinux"}`)
			Db2ParamsFileErr := os.WriteFile("tempdir/db2-params.json", Db2ParamsContents, 0644)
			if Db2ParamsFileErr != nil {
				Fail(Db2ParamsFileErr.Error())
			}
			SapHanaParamsContents := []byte(`{"backintProtocolVersion": "1.0", "hosts": ["testString","anotherTestString"], "scriptDir": "testString", "sourceName": "testString"}`)
			SapHanaParamsFileErr := os.WriteFile("tempdir/sap-hana-params.json", SapHanaParamsContents, 0644)
			if SapHanaParamsFileErr != nil {
				Fail(SapHanaParamsFileErr.Error())
			}
			PhysicalParamsContents := []byte(`{"endpoint": "xxx.xx.xx.xx", "forceRegister": true, "hostType": "kLinux", "physicalType": "kGroup", "applications": ["kSQL","kOracle"]}`)
			PhysicalParamsFileErr := os.WriteFile("tempdir/physical-params.json", PhysicalParamsContents, 0644)
			if PhysicalParamsFileErr != nil {
				Fail(PhysicalParamsFileErr.Error())
			}
			KubernetesParamsContents := []byte(`{"autoProtectConfig": {"errorMessage": "testString", "isDefaultAutoProtected": true, "policyId": "testString", "protectionGroupId": "testString", "storageDomainId": 26}, "clientPrivateKey": "testString", "cohesityDataprotectPluginImageLocation": "testString", "dataMoverImageLocation": "testString", "datamoverHostportNumber": 38, "datamoverServiceType": "kNodePort", "defaultVlanParams": {"disableVlan": true, "interfaceName": "testString", "vlanId": 38}, "endpoint": "testString", "initContainerImageLocation": "testString", "kubernetesDistribution": "kOpenshift", "kubernetesType": "kCluster", "priorityClassName": "testString", "registryBaseUrl": "testString", "resourceAnnotations": [{"key": "testString", "value": "testString"}], "resourceLabels": [{"key": "testString", "value": "testString"}], "sanFields": ["testString","anotherTestString"], "serviceAnnotations": [{"key": "testString", "value": "testString"}], "upgradeMode": "kManual", "veleroAwsPluginImageLocation": "testString", "veleroImageLocation": "testString", "veleroOpenshiftPluginImageLocation": "testString", "vlanInfoVec": [{"serviceAnnotations": [{"key": "testString", "value": "testString"}], "vlanParams": {"disableVlan": true, "interfaceName": "testString", "vlanId": 38}}]}`)
			KubernetesParamsFileErr := os.WriteFile("tempdir/kubernetes-params.json", KubernetesParamsContents, 0644)
			if KubernetesParamsFileErr != nil {
				Fail(KubernetesParamsFileErr.Error())
			}

			ID := `--id=26`
			XIBMTenantID := `--xibm-tenant-id=tenantId`
			Environment := `--environment=kPhysical`
			Name := `--name=update-protection-source`
			IsInternalEncrypted := `--is-internal-encrypted=true`
			EncryptionKey := `--encryption-key=encryptionKey`
			ConnectionID := `--connection-id=26`
			Connections := `--connections=@tempdir/connections.json`
			ConnectorGroupID := `--connector-group-id=26`
			AdvancedConfigs := `--advanced-configs=@tempdir/advanced-configs.json`
			DataSourceConnectionID := `--data-source-connection-id=DatasourceConnectionId`
			LastModifiedTimestampUsecs := `--last-modified-timestamp-usecs=26`
			Db2Params := `--db2-params=@tempdir/db2-params.json`
			SapHanaParams := `--sap-hana-params=@tempdir/sap-hana-params.json`
			PhysicalParams := `--physical-params=@tempdir/physical-params.json`
			KubernetesParams := `--kubernetes-params=@tempdir/kubernetes-params.json`

			argsWithFiles := []string{
				ID,
				XIBMTenantID,
				Environment,
				Name,
				IsInternalEncrypted,
				EncryptionKey,
				ConnectionID,
				Connections,
				ConnectorGroupID,
				AdvancedConfigs,
				DataSourceConnectionID,
				LastModifiedTimestampUsecs,
				Db2Params,
				SapHanaParams,
				PhysicalParams,
				KubernetesParams,
			}
			command.SetArgs(argsWithFiles)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for UpdateProtectionSourceRegistration", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewUpdateProtectionSourceRegistrationCommandRunner(negativeFakeUtils, UpdateProtectionSourceRegistrationErrorSender{})
			command := backuprecoveryv1.GetUpdateProtectionSourceRegistrationCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("PatchProtectionSourceRegistration", func() {
		// put together mock arguments
		ID := `--id=26`
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		Environment := `--environment=kPhysical`

		args := []string{
			ID,
			XIBMTenantID,
			Environment,
		}

		It("Puts together PatchProtectionSourceRegistration options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewPatchProtectionSourceRegistrationCommandRunner(positiveFakeUtils, PatchProtectionSourceRegistrationMockSender{})
			command := backuprecoveryv1.GetPatchProtectionSourceRegistrationCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for PatchProtectionSourceRegistration", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewPatchProtectionSourceRegistrationCommandRunner(negativeFakeUtils, PatchProtectionSourceRegistrationErrorSender{})
			command := backuprecoveryv1.GetPatchProtectionSourceRegistrationCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("DeleteProtectionSourceRegistration", func() {
		// put together mock arguments
		ID := `--id=26`
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		DeleteConnectorAgent := `--delete-connector-agent=true`

		args := []string{
			ID,
			XIBMTenantID,
			DeleteConnectorAgent,
		}

		It("Puts together DeleteProtectionSourceRegistration options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewDeleteProtectionSourceRegistrationCommandRunner(positiveFakeUtils, DeleteProtectionSourceRegistrationMockSender{})
			command := backuprecoveryv1.GetDeleteProtectionSourceRegistrationCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for DeleteProtectionSourceRegistration", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewDeleteProtectionSourceRegistrationCommandRunner(negativeFakeUtils, DeleteProtectionSourceRegistrationErrorSender{})
			command := backuprecoveryv1.GetDeleteProtectionSourceRegistrationCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("RefreshProtectionSourceByID", func() {
		// put together mock arguments
		ID := `--id=26`
		XIBMTenantID := `--xibm-tenant-id=tenantId`

		args := []string{
			ID,
			XIBMTenantID,
		}

		It("Puts together RefreshProtectionSourceByID options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewRefreshProtectionSourceByIDCommandRunner(positiveFakeUtils, RefreshProtectionSourceByIDMockSender{})
			command := backuprecoveryv1.GetRefreshProtectionSourceByIDCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for RefreshProtectionSourceByID", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewRefreshProtectionSourceByIDCommandRunner(negativeFakeUtils, RefreshProtectionSourceByIDErrorSender{})
			command := backuprecoveryv1.GetRefreshProtectionSourceByIDCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("GetUpgradeTasks", func() {
		// put together mock arguments
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		Ids := `--ids=26,27`

		args := []string{
			XIBMTenantID,
			Ids,
		}

		It("Puts together GetUpgradeTasks options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetUpgradeTasksCommandRunner(positiveFakeUtils, GetUpgradeTasksMockSender{})
			command := backuprecoveryv1.GetGetUpgradeTasksCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for GetUpgradeTasks", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetUpgradeTasksCommandRunner(negativeFakeUtils, GetUpgradeTasksErrorSender{})
			command := backuprecoveryv1.GetGetUpgradeTasksCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("CreateUpgradeTask", func() {
		// put together mock arguments
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		AgentIDs := `--agent-ids=26,27`
		Description := `--description=Upgrade task`
		Name := `--name=create-upgrade-task`
		RetryTaskID := `--retry-task-id=26`
		ScheduleEndTimeUsecs := `--schedule-end-time-usecs=26`
		ScheduleTimeUsecs := `--schedule-time-usecs=26`

		args := []string{
			XIBMTenantID,
			AgentIDs,
			Description,
			Name,
			RetryTaskID,
			ScheduleEndTimeUsecs,
			ScheduleTimeUsecs,
		}

		It("Puts together CreateUpgradeTask options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewCreateUpgradeTaskCommandRunner(positiveFakeUtils, CreateUpgradeTaskMockSender{})
			command := backuprecoveryv1.GetCreateUpgradeTaskCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for CreateUpgradeTask", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewCreateUpgradeTaskCommandRunner(negativeFakeUtils, CreateUpgradeTaskErrorSender{})
			command := backuprecoveryv1.GetCreateUpgradeTaskCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("GetProtectionPolicies", func() {
		// put together mock arguments
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		RequestInitiatorType := `--request-initiator-type=UIUser`
		Ids := `--ids=policyId1`
		PolicyNames := `--policy-names=policyName1`
		Types := `--types=Regular,Internal`
		ExcludeLinkedPolicies := `--exclude-linked-policies=true`
		IncludeReplicatedPolicies := `--include-replicated-policies=true`
		IncludeStats := `--include-stats=true`
		VaultIds := `--vault-ids=26,27`

		args := []string{
			XIBMTenantID,
			RequestInitiatorType,
			Ids,
			PolicyNames,
			Types,
			ExcludeLinkedPolicies,
			IncludeReplicatedPolicies,
			IncludeStats,
			VaultIds,
		}

		It("Puts together GetProtectionPolicies options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetProtectionPoliciesCommandRunner(positiveFakeUtils, GetProtectionPoliciesMockSender{})
			command := backuprecoveryv1.GetGetProtectionPoliciesCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for GetProtectionPolicies", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetProtectionPoliciesCommandRunner(negativeFakeUtils, GetProtectionPoliciesErrorSender{})
			command := backuprecoveryv1.GetGetProtectionPoliciesCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("CreateProtectionPolicy", func() {
		// put together mock arguments
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		Name := `--name=create-protection-policy`
		BackupPolicy := `--backup-policy={"regular": {"incremental": {"schedule": {"unit": "Minutes", "minuteSchedule": {"frequency": 1}, "hourSchedule": {"frequency": 1}, "daySchedule": {"frequency": 1}, "weekSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"]}, "monthSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"], "weekOfMonth": "First", "dayOfMonth": 10}, "yearSchedule": {"dayOfYear": "First"}}}, "full": {"schedule": {"unit": "Days", "daySchedule": {"frequency": 1}, "weekSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"]}, "monthSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"], "weekOfMonth": "First", "dayOfMonth": 10}, "yearSchedule": {"dayOfYear": "First"}}}, "fullBackups": [{"schedule": {"unit": "Days", "daySchedule": {"frequency": 1}, "weekSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"]}, "monthSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"], "weekOfMonth": "First", "dayOfMonth": 10}, "yearSchedule": {"dayOfYear": "First"}}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}}], "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "primaryBackupTarget": {"targetType": "Local", "archivalTargetSettings": {"targetId": 26, "tierSettings": {"awsTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kAmazonS3Standard"}]}, "azureTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kAzureTierHot"}]}, "cloudPlatform": "AWS", "googleTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kGoogleStandard"}]}, "oracleTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kOracleTierStandard"}]}}}, "useDefaultBackupTarget": true}}, "log": {"schedule": {"unit": "Minutes", "minuteSchedule": {"frequency": 1}, "hourSchedule": {"frequency": 1}}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}}, "bmr": {"schedule": {"unit": "Days", "daySchedule": {"frequency": 1}, "weekSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"]}, "monthSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"], "weekOfMonth": "First", "dayOfMonth": 10}, "yearSchedule": {"dayOfYear": "First"}}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}}, "cdp": {"retention": {"unit": "Minutes", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}}, "storageArraySnapshot": {"schedule": {"unit": "Minutes", "minuteSchedule": {"frequency": 1}, "hourSchedule": {"frequency": 1}, "daySchedule": {"frequency": 1}, "weekSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"]}, "monthSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"], "weekOfMonth": "First", "dayOfMonth": 10}, "yearSchedule": {"dayOfYear": "First"}}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}}, "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}]}`
		Description := `--description=Protection Policy`
		BlackoutWindow := `--blackout-window=[{"day": "Sunday", "startTime": {"hour": 1, "minute": 15, "timeZone": "America/Los_Angeles"}, "endTime": {"hour": 1, "minute": 15, "timeZone": "America/Los_Angeles"}, "configId": "Config-Id"}]`
		ExtendedRetention := `--extended-retention=[{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "runType": "Regular", "configId": "Config-Id"}]`
		RemoteTargetPolicy := `--remote-target-policy={"replicationTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "awsTargetConfig": {"region": 26, "sourceId": 26}, "azureTargetConfig": {"resourceGroup": 26, "sourceId": 26}, "targetType": "RemoteCluster", "remoteTargetConfig": {"clusterId": 26}}], "archivalTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "targetId": 5, "targetName": "Failover-External", "tierSettings": {"awsTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kAmazonS3Standard"}]}, "azureTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kAzureTierHot"}]}, "cloudPlatform": "AWS", "googleTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kGoogleStandard"}]}, "oracleTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kOracleTierStandard"}]}}, "extendedRetention": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "runType": "Regular", "configId": "Config-Id"}]}], "cloudSpinTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "target": {"awsParams": {"customTagList": [{"key": "custom-tag-key", "value": "custom-tag-value"}], "region": 3, "subnetId": 26, "vpcId": 26}, "azureParams": {"availabilitySetId": 26, "networkResourceGroupId": 26, "resourceGroupId": 26, "storageAccountId": 26, "storageContainerId": 26, "storageResourceGroupId": 26, "tempVmResourceGroupId": 26, "tempVmStorageAccountId": 26, "tempVmStorageContainerId": 26, "tempVmSubnetId": 26, "tempVmVirtualNetworkId": 26}, "id": 2}}], "onpremDeployTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "params": {"id": 4}}], "rpaasTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "targetId": 5, "targetType": "Tape"}]}`
		CascadedTargetsConfig := `--cascaded-targets-config=[{"sourceClusterId": 26, "remoteTargets": {"replicationTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "awsTargetConfig": {"region": 26, "sourceId": 26}, "azureTargetConfig": {"resourceGroup": 26, "sourceId": 26}, "targetType": "RemoteCluster", "remoteTargetConfig": {"clusterId": 26}}], "archivalTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "targetId": 5, "targetName": "Failover-External", "tierSettings": {"awsTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kAmazonS3Standard"}]}, "azureTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kAzureTierHot"}]}, "cloudPlatform": "AWS", "googleTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kGoogleStandard"}]}, "oracleTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kOracleTierStandard"}]}}, "extendedRetention": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "runType": "Regular", "configId": "Config-Id"}]}], "cloudSpinTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "target": {"awsParams": {"customTagList": [{"key": "custom-tag-key", "value": "custom-tag-value"}], "region": 3, "subnetId": 26, "vpcId": 26}, "azureParams": {"availabilitySetId": 26, "networkResourceGroupId": 26, "resourceGroupId": 26, "storageAccountId": 26, "storageContainerId": 26, "storageResourceGroupId": 26, "tempVmResourceGroupId": 26, "tempVmStorageAccountId": 26, "tempVmStorageContainerId": 26, "tempVmSubnetId": 26, "tempVmVirtualNetworkId": 26}, "id": 2}}], "onpremDeployTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "params": {"id": 4}}], "rpaasTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "targetId": 5, "targetType": "Tape"}]}}]`
		RetryOptions := `--retry-options={"retries": 0, "retryIntervalMins": 1}`
		DataLock := `--data-lock=Compliance`
		Version := `--version=38`
		IsCBSEnabled := `--is-cbs-enabled=true`
		LastModificationTimeUsecs := `--last-modification-time-usecs=26`
		TemplateID := `--template-id=protection-policy-template`

		args := []string{
			XIBMTenantID,
			Name,
			BackupPolicy,
			Description,
			BlackoutWindow,
			ExtendedRetention,
			RemoteTargetPolicy,
			CascadedTargetsConfig,
			RetryOptions,
			DataLock,
			Version,
			IsCBSEnabled,
			LastModificationTimeUsecs,
			TemplateID,
		}

		It("Puts together CreateProtectionPolicy options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewCreateProtectionPolicyCommandRunner(positiveFakeUtils, CreateProtectionPolicyMockSender{})
			command := backuprecoveryv1.GetCreateProtectionPolicyCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Reads JSON strings from a file when argument starts with @ symbol", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewCreateProtectionPolicyCommandRunner(positiveFakeUtils, CreateProtectionPolicyMockSender{})
			command := backuprecoveryv1.GetCreateProtectionPolicyCommand(runner)

			// Set up files for all arguments that support reading a JSON string from a file.
			defer GinkgoRecover()
			BackupPolicyContents := []byte(`{"regular": {"incremental": {"schedule": {"unit": "Minutes", "minuteSchedule": {"frequency": 1}, "hourSchedule": {"frequency": 1}, "daySchedule": {"frequency": 1}, "weekSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"]}, "monthSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"], "weekOfMonth": "First", "dayOfMonth": 10}, "yearSchedule": {"dayOfYear": "First"}}}, "full": {"schedule": {"unit": "Days", "daySchedule": {"frequency": 1}, "weekSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"]}, "monthSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"], "weekOfMonth": "First", "dayOfMonth": 10}, "yearSchedule": {"dayOfYear": "First"}}}, "fullBackups": [{"schedule": {"unit": "Days", "daySchedule": {"frequency": 1}, "weekSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"]}, "monthSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"], "weekOfMonth": "First", "dayOfMonth": 10}, "yearSchedule": {"dayOfYear": "First"}}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}}], "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "primaryBackupTarget": {"targetType": "Local", "archivalTargetSettings": {"targetId": 26, "tierSettings": {"awsTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kAmazonS3Standard"}]}, "azureTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kAzureTierHot"}]}, "cloudPlatform": "AWS", "googleTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kGoogleStandard"}]}, "oracleTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kOracleTierStandard"}]}}}, "useDefaultBackupTarget": true}}, "log": {"schedule": {"unit": "Minutes", "minuteSchedule": {"frequency": 1}, "hourSchedule": {"frequency": 1}}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}}, "bmr": {"schedule": {"unit": "Days", "daySchedule": {"frequency": 1}, "weekSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"]}, "monthSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"], "weekOfMonth": "First", "dayOfMonth": 10}, "yearSchedule": {"dayOfYear": "First"}}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}}, "cdp": {"retention": {"unit": "Minutes", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}}, "storageArraySnapshot": {"schedule": {"unit": "Minutes", "minuteSchedule": {"frequency": 1}, "hourSchedule": {"frequency": 1}, "daySchedule": {"frequency": 1}, "weekSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"]}, "monthSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"], "weekOfMonth": "First", "dayOfMonth": 10}, "yearSchedule": {"dayOfYear": "First"}}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}}, "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}]}`)
			BackupPolicyFileErr := os.WriteFile("tempdir/backup-policy.json", BackupPolicyContents, 0644)
			if BackupPolicyFileErr != nil {
				Fail(BackupPolicyFileErr.Error())
			}
			BlackoutWindowContents := []byte(`[{"day": "Sunday", "startTime": {"hour": 1, "minute": 15, "timeZone": "America/Los_Angeles"}, "endTime": {"hour": 1, "minute": 15, "timeZone": "America/Los_Angeles"}, "configId": "Config-Id"}]`)
			BlackoutWindowFileErr := os.WriteFile("tempdir/blackout-window.json", BlackoutWindowContents, 0644)
			if BlackoutWindowFileErr != nil {
				Fail(BlackoutWindowFileErr.Error())
			}
			ExtendedRetentionContents := []byte(`[{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "runType": "Regular", "configId": "Config-Id"}]`)
			ExtendedRetentionFileErr := os.WriteFile("tempdir/extended-retention.json", ExtendedRetentionContents, 0644)
			if ExtendedRetentionFileErr != nil {
				Fail(ExtendedRetentionFileErr.Error())
			}
			RemoteTargetPolicyContents := []byte(`{"replicationTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "awsTargetConfig": {"region": 26, "sourceId": 26}, "azureTargetConfig": {"resourceGroup": 26, "sourceId": 26}, "targetType": "RemoteCluster", "remoteTargetConfig": {"clusterId": 26}}], "archivalTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "targetId": 5, "targetName": "Failover-External", "tierSettings": {"awsTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kAmazonS3Standard"}]}, "azureTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kAzureTierHot"}]}, "cloudPlatform": "AWS", "googleTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kGoogleStandard"}]}, "oracleTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kOracleTierStandard"}]}}, "extendedRetention": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "runType": "Regular", "configId": "Config-Id"}]}], "cloudSpinTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "target": {"awsParams": {"customTagList": [{"key": "custom-tag-key", "value": "custom-tag-value"}], "region": 3, "subnetId": 26, "vpcId": 26}, "azureParams": {"availabilitySetId": 26, "networkResourceGroupId": 26, "resourceGroupId": 26, "storageAccountId": 26, "storageContainerId": 26, "storageResourceGroupId": 26, "tempVmResourceGroupId": 26, "tempVmStorageAccountId": 26, "tempVmStorageContainerId": 26, "tempVmSubnetId": 26, "tempVmVirtualNetworkId": 26}, "id": 2}}], "onpremDeployTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "params": {"id": 4}}], "rpaasTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "targetId": 5, "targetType": "Tape"}]}`)
			RemoteTargetPolicyFileErr := os.WriteFile("tempdir/remote-target-policy.json", RemoteTargetPolicyContents, 0644)
			if RemoteTargetPolicyFileErr != nil {
				Fail(RemoteTargetPolicyFileErr.Error())
			}
			CascadedTargetsConfigContents := []byte(`[{"sourceClusterId": 26, "remoteTargets": {"replicationTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "awsTargetConfig": {"region": 26, "sourceId": 26}, "azureTargetConfig": {"resourceGroup": 26, "sourceId": 26}, "targetType": "RemoteCluster", "remoteTargetConfig": {"clusterId": 26}}], "archivalTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "targetId": 5, "targetName": "Failover-External", "tierSettings": {"awsTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kAmazonS3Standard"}]}, "azureTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kAzureTierHot"}]}, "cloudPlatform": "AWS", "googleTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kGoogleStandard"}]}, "oracleTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kOracleTierStandard"}]}}, "extendedRetention": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "runType": "Regular", "configId": "Config-Id"}]}], "cloudSpinTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "target": {"awsParams": {"customTagList": [{"key": "custom-tag-key", "value": "custom-tag-value"}], "region": 3, "subnetId": 26, "vpcId": 26}, "azureParams": {"availabilitySetId": 26, "networkResourceGroupId": 26, "resourceGroupId": 26, "storageAccountId": 26, "storageContainerId": 26, "storageResourceGroupId": 26, "tempVmResourceGroupId": 26, "tempVmStorageAccountId": 26, "tempVmStorageContainerId": 26, "tempVmSubnetId": 26, "tempVmVirtualNetworkId": 26}, "id": 2}}], "onpremDeployTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "params": {"id": 4}}], "rpaasTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "targetId": 5, "targetType": "Tape"}]}}]`)
			CascadedTargetsConfigFileErr := os.WriteFile("tempdir/cascaded-targets-config.json", CascadedTargetsConfigContents, 0644)
			if CascadedTargetsConfigFileErr != nil {
				Fail(CascadedTargetsConfigFileErr.Error())
			}
			RetryOptionsContents := []byte(`{"retries": 0, "retryIntervalMins": 1}`)
			RetryOptionsFileErr := os.WriteFile("tempdir/retry-options.json", RetryOptionsContents, 0644)
			if RetryOptionsFileErr != nil {
				Fail(RetryOptionsFileErr.Error())
			}

			XIBMTenantID := `--xibm-tenant-id=tenantId`
			Name := `--name=create-protection-policy`
			BackupPolicy := `--backup-policy=@tempdir/backup-policy.json`
			Description := `--description=Protection Policy`
			BlackoutWindow := `--blackout-window=@tempdir/blackout-window.json`
			ExtendedRetention := `--extended-retention=@tempdir/extended-retention.json`
			RemoteTargetPolicy := `--remote-target-policy=@tempdir/remote-target-policy.json`
			CascadedTargetsConfig := `--cascaded-targets-config=@tempdir/cascaded-targets-config.json`
			RetryOptions := `--retry-options=@tempdir/retry-options.json`
			DataLock := `--data-lock=Compliance`
			Version := `--version=38`
			IsCBSEnabled := `--is-cbs-enabled=true`
			LastModificationTimeUsecs := `--last-modification-time-usecs=26`
			TemplateID := `--template-id=protection-policy-template`

			argsWithFiles := []string{
				XIBMTenantID,
				Name,
				BackupPolicy,
				Description,
				BlackoutWindow,
				ExtendedRetention,
				RemoteTargetPolicy,
				CascadedTargetsConfig,
				RetryOptions,
				DataLock,
				Version,
				IsCBSEnabled,
				LastModificationTimeUsecs,
				TemplateID,
			}
			command.SetArgs(argsWithFiles)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for CreateProtectionPolicy", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewCreateProtectionPolicyCommandRunner(negativeFakeUtils, CreateProtectionPolicyErrorSender{})
			command := backuprecoveryv1.GetCreateProtectionPolicyCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("GetProtectionPolicyByID", func() {
		// put together mock arguments
		ID := `--id=testString`
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		RequestInitiatorType := `--request-initiator-type=UIUser`

		args := []string{
			ID,
			XIBMTenantID,
			RequestInitiatorType,
		}

		It("Puts together GetProtectionPolicyByID options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetProtectionPolicyByIDCommandRunner(positiveFakeUtils, GetProtectionPolicyByIDMockSender{})
			command := backuprecoveryv1.GetGetProtectionPolicyByIDCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for GetProtectionPolicyByID", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetProtectionPolicyByIDCommandRunner(negativeFakeUtils, GetProtectionPolicyByIDErrorSender{})
			command := backuprecoveryv1.GetGetProtectionPolicyByIDCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("UpdateProtectionPolicy", func() {
		// put together mock arguments
		ID := `--id=testString`
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		Name := `--name=update-protection-policy`
		BackupPolicy := `--backup-policy={"regular": {"incremental": {"schedule": {"unit": "Minutes", "minuteSchedule": {"frequency": 1}, "hourSchedule": {"frequency": 1}, "daySchedule": {"frequency": 1}, "weekSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"]}, "monthSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"], "weekOfMonth": "First", "dayOfMonth": 10}, "yearSchedule": {"dayOfYear": "First"}}}, "full": {"schedule": {"unit": "Days", "daySchedule": {"frequency": 1}, "weekSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"]}, "monthSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"], "weekOfMonth": "First", "dayOfMonth": 10}, "yearSchedule": {"dayOfYear": "First"}}}, "fullBackups": [{"schedule": {"unit": "Days", "daySchedule": {"frequency": 1}, "weekSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"]}, "monthSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"], "weekOfMonth": "First", "dayOfMonth": 10}, "yearSchedule": {"dayOfYear": "First"}}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}}], "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "primaryBackupTarget": {"targetType": "Local", "archivalTargetSettings": {"targetId": 26, "tierSettings": {"awsTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kAmazonS3Standard"}]}, "azureTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kAzureTierHot"}]}, "cloudPlatform": "AWS", "googleTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kGoogleStandard"}]}, "oracleTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kOracleTierStandard"}]}}}, "useDefaultBackupTarget": true}}, "log": {"schedule": {"unit": "Minutes", "minuteSchedule": {"frequency": 1}, "hourSchedule": {"frequency": 1}}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}}, "bmr": {"schedule": {"unit": "Days", "daySchedule": {"frequency": 1}, "weekSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"]}, "monthSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"], "weekOfMonth": "First", "dayOfMonth": 10}, "yearSchedule": {"dayOfYear": "First"}}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}}, "cdp": {"retention": {"unit": "Minutes", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}}, "storageArraySnapshot": {"schedule": {"unit": "Minutes", "minuteSchedule": {"frequency": 1}, "hourSchedule": {"frequency": 1}, "daySchedule": {"frequency": 1}, "weekSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"]}, "monthSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"], "weekOfMonth": "First", "dayOfMonth": 10}, "yearSchedule": {"dayOfYear": "First"}}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}}, "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}]}`
		Description := `--description=Protection Policy`
		BlackoutWindow := `--blackout-window=[{"day": "Sunday", "startTime": {"hour": 1, "minute": 15, "timeZone": "America/Los_Angeles"}, "endTime": {"hour": 1, "minute": 15, "timeZone": "America/Los_Angeles"}, "configId": "Config-Id"}]`
		ExtendedRetention := `--extended-retention=[{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "runType": "Regular", "configId": "Config-Id"}]`
		RemoteTargetPolicy := `--remote-target-policy={"replicationTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "awsTargetConfig": {"region": 26, "sourceId": 26}, "azureTargetConfig": {"resourceGroup": 26, "sourceId": 26}, "targetType": "RemoteCluster", "remoteTargetConfig": {"clusterId": 26}}], "archivalTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "targetId": 5, "targetName": "testString", "tierSettings": {"awsTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kAmazonS3Standard"}]}, "azureTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kAzureTierHot"}]}, "cloudPlatform": "AWS", "googleTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kGoogleStandard"}]}, "oracleTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kOracleTierStandard"}]}}, "extendedRetention": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "runType": "Regular", "configId": "Config-Id"}]}], "cloudSpinTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "target": {"awsParams": {"customTagList": [{"key": "custom-tag-key", "value": "custom-tag-value"}], "region": 3, "subnetId": 26, "vpcId": 26}, "azureParams": {"availabilitySetId": 26, "networkResourceGroupId": 26, "resourceGroupId": 26, "storageAccountId": 26, "storageContainerId": 26, "storageResourceGroupId": 26, "tempVmResourceGroupId": 26, "tempVmStorageAccountId": 26, "tempVmStorageContainerId": 26, "tempVmSubnetId": 26, "tempVmVirtualNetworkId": 26}, "id": 2}}], "onpremDeployTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "params": {"id": 4}}], "rpaasTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "targetId": 5, "targetType": "Tape"}]}`
		CascadedTargetsConfig := `--cascaded-targets-config=[{"sourceClusterId": 26, "remoteTargets": {"replicationTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "awsTargetConfig": {"region": 26, "sourceId": 26}, "azureTargetConfig": {"resourceGroup": 26, "sourceId": 26}, "targetType": "RemoteCluster", "remoteTargetConfig": {"clusterId": 26}}], "archivalTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "targetId": 5, "targetName": "testString", "tierSettings": {"awsTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kAmazonS3Standard"}]}, "azureTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kAzureTierHot"}]}, "cloudPlatform": "AWS", "googleTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kGoogleStandard"}]}, "oracleTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kOracleTierStandard"}]}}, "extendedRetention": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "runType": "Regular", "configId": "Config-Id"}]}], "cloudSpinTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "target": {"awsParams": {"customTagList": [{"key": "custom-tag-key", "value": "custom-tag-value"}], "region": 3, "subnetId": 26, "vpcId": 26}, "azureParams": {"availabilitySetId": 26, "networkResourceGroupId": 26, "resourceGroupId": 26, "storageAccountId": 26, "storageContainerId": 26, "storageResourceGroupId": 26, "tempVmResourceGroupId": 26, "tempVmStorageAccountId": 26, "tempVmStorageContainerId": 26, "tempVmSubnetId": 26, "tempVmVirtualNetworkId": 26}, "id": 2}}], "onpremDeployTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "params": {"id": 4}}], "rpaasTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "targetId": 5, "targetType": "Tape"}]}}]`
		RetryOptions := `--retry-options={"retries": 0, "retryIntervalMins": 1}`
		DataLock := `--data-lock=Compliance`
		Version := `--version=38`
		IsCBSEnabled := `--is-cbs-enabled=true`
		LastModificationTimeUsecs := `--last-modification-time-usecs=26`
		TemplateID := `--template-id=protection-policy-template`

		args := []string{
			ID,
			XIBMTenantID,
			Name,
			BackupPolicy,
			Description,
			BlackoutWindow,
			ExtendedRetention,
			RemoteTargetPolicy,
			CascadedTargetsConfig,
			RetryOptions,
			DataLock,
			Version,
			IsCBSEnabled,
			LastModificationTimeUsecs,
			TemplateID,
		}

		It("Puts together UpdateProtectionPolicy options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewUpdateProtectionPolicyCommandRunner(positiveFakeUtils, UpdateProtectionPolicyMockSender{})
			command := backuprecoveryv1.GetUpdateProtectionPolicyCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Reads JSON strings from a file when argument starts with @ symbol", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewUpdateProtectionPolicyCommandRunner(positiveFakeUtils, UpdateProtectionPolicyMockSender{})
			command := backuprecoveryv1.GetUpdateProtectionPolicyCommand(runner)

			// Set up files for all arguments that support reading a JSON string from a file.
			defer GinkgoRecover()
			BackupPolicyContents := []byte(`{"regular": {"incremental": {"schedule": {"unit": "Minutes", "minuteSchedule": {"frequency": 1}, "hourSchedule": {"frequency": 1}, "daySchedule": {"frequency": 1}, "weekSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"]}, "monthSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"], "weekOfMonth": "First", "dayOfMonth": 10}, "yearSchedule": {"dayOfYear": "First"}}}, "full": {"schedule": {"unit": "Days", "daySchedule": {"frequency": 1}, "weekSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"]}, "monthSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"], "weekOfMonth": "First", "dayOfMonth": 10}, "yearSchedule": {"dayOfYear": "First"}}}, "fullBackups": [{"schedule": {"unit": "Days", "daySchedule": {"frequency": 1}, "weekSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"]}, "monthSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"], "weekOfMonth": "First", "dayOfMonth": 10}, "yearSchedule": {"dayOfYear": "First"}}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}}], "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "primaryBackupTarget": {"targetType": "Local", "archivalTargetSettings": {"targetId": 26, "tierSettings": {"awsTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kAmazonS3Standard"}]}, "azureTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kAzureTierHot"}]}, "cloudPlatform": "AWS", "googleTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kGoogleStandard"}]}, "oracleTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kOracleTierStandard"}]}}}, "useDefaultBackupTarget": true}}, "log": {"schedule": {"unit": "Minutes", "minuteSchedule": {"frequency": 1}, "hourSchedule": {"frequency": 1}}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}}, "bmr": {"schedule": {"unit": "Days", "daySchedule": {"frequency": 1}, "weekSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"]}, "monthSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"], "weekOfMonth": "First", "dayOfMonth": 10}, "yearSchedule": {"dayOfYear": "First"}}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}}, "cdp": {"retention": {"unit": "Minutes", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}}, "storageArraySnapshot": {"schedule": {"unit": "Minutes", "minuteSchedule": {"frequency": 1}, "hourSchedule": {"frequency": 1}, "daySchedule": {"frequency": 1}, "weekSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"]}, "monthSchedule": {"dayOfWeek": ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"], "weekOfMonth": "First", "dayOfMonth": 10}, "yearSchedule": {"dayOfYear": "First"}}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}}, "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}]}`)
			BackupPolicyFileErr := os.WriteFile("tempdir/backup-policy.json", BackupPolicyContents, 0644)
			if BackupPolicyFileErr != nil {
				Fail(BackupPolicyFileErr.Error())
			}
			BlackoutWindowContents := []byte(`[{"day": "Sunday", "startTime": {"hour": 1, "minute": 15, "timeZone": "America/Los_Angeles"}, "endTime": {"hour": 1, "minute": 15, "timeZone": "America/Los_Angeles"}, "configId": "Config-Id"}]`)
			BlackoutWindowFileErr := os.WriteFile("tempdir/blackout-window.json", BlackoutWindowContents, 0644)
			if BlackoutWindowFileErr != nil {
				Fail(BlackoutWindowFileErr.Error())
			}
			ExtendedRetentionContents := []byte(`[{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "runType": "Regular", "configId": "Config-Id"}]`)
			ExtendedRetentionFileErr := os.WriteFile("tempdir/extended-retention.json", ExtendedRetentionContents, 0644)
			if ExtendedRetentionFileErr != nil {
				Fail(ExtendedRetentionFileErr.Error())
			}
			RemoteTargetPolicyContents := []byte(`{"replicationTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "awsTargetConfig": {"region": 26, "sourceId": 26}, "azureTargetConfig": {"resourceGroup": 26, "sourceId": 26}, "targetType": "RemoteCluster", "remoteTargetConfig": {"clusterId": 26}}], "archivalTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "targetId": 5, "targetName": "testString", "tierSettings": {"awsTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kAmazonS3Standard"}]}, "azureTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kAzureTierHot"}]}, "cloudPlatform": "AWS", "googleTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kGoogleStandard"}]}, "oracleTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kOracleTierStandard"}]}}, "extendedRetention": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "runType": "Regular", "configId": "Config-Id"}]}], "cloudSpinTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "target": {"awsParams": {"customTagList": [{"key": "custom-tag-key", "value": "custom-tag-value"}], "region": 3, "subnetId": 26, "vpcId": 26}, "azureParams": {"availabilitySetId": 26, "networkResourceGroupId": 26, "resourceGroupId": 26, "storageAccountId": 26, "storageContainerId": 26, "storageResourceGroupId": 26, "tempVmResourceGroupId": 26, "tempVmStorageAccountId": 26, "tempVmStorageContainerId": 26, "tempVmSubnetId": 26, "tempVmVirtualNetworkId": 26}, "id": 2}}], "onpremDeployTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "params": {"id": 4}}], "rpaasTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "targetId": 5, "targetType": "Tape"}]}`)
			RemoteTargetPolicyFileErr := os.WriteFile("tempdir/remote-target-policy.json", RemoteTargetPolicyContents, 0644)
			if RemoteTargetPolicyFileErr != nil {
				Fail(RemoteTargetPolicyFileErr.Error())
			}
			CascadedTargetsConfigContents := []byte(`[{"sourceClusterId": 26, "remoteTargets": {"replicationTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "awsTargetConfig": {"region": 26, "sourceId": 26}, "azureTargetConfig": {"resourceGroup": 26, "sourceId": 26}, "targetType": "RemoteCluster", "remoteTargetConfig": {"clusterId": 26}}], "archivalTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "targetId": 5, "targetName": "testString", "tierSettings": {"awsTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kAmazonS3Standard"}]}, "azureTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kAzureTierHot"}]}, "cloudPlatform": "AWS", "googleTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kGoogleStandard"}]}, "oracleTiering": {"tiers": [{"moveAfterUnit": "Days", "moveAfter": 26, "tierType": "kOracleTierStandard"}]}}, "extendedRetention": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "runType": "Regular", "configId": "Config-Id"}]}], "cloudSpinTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "target": {"awsParams": {"customTagList": [{"key": "custom-tag-key", "value": "custom-tag-value"}], "region": 3, "subnetId": 26, "vpcId": 26}, "azureParams": {"availabilitySetId": 26, "networkResourceGroupId": 26, "resourceGroupId": 26, "storageAccountId": 26, "storageContainerId": 26, "storageResourceGroupId": 26, "tempVmResourceGroupId": 26, "tempVmStorageAccountId": 26, "tempVmStorageContainerId": 26, "tempVmSubnetId": 26, "tempVmVirtualNetworkId": 26}, "id": 2}}], "onpremDeployTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "params": {"id": 4}}], "rpaasTargets": [{"schedule": {"unit": "Runs", "frequency": 3}, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnRunSuccess": true, "configId": "Config-Id", "backupRunType": "Regular", "runTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "logRetention": {"unit": "Days", "duration": 0, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "targetId": 5, "targetType": "Tape"}]}}]`)
			CascadedTargetsConfigFileErr := os.WriteFile("tempdir/cascaded-targets-config.json", CascadedTargetsConfigContents, 0644)
			if CascadedTargetsConfigFileErr != nil {
				Fail(CascadedTargetsConfigFileErr.Error())
			}
			RetryOptionsContents := []byte(`{"retries": 0, "retryIntervalMins": 1}`)
			RetryOptionsFileErr := os.WriteFile("tempdir/retry-options.json", RetryOptionsContents, 0644)
			if RetryOptionsFileErr != nil {
				Fail(RetryOptionsFileErr.Error())
			}

			ID := `--id=testString`
			XIBMTenantID := `--xibm-tenant-id=tenantId`
			Name := `--name=update-protection-policy`
			BackupPolicy := `--backup-policy=@tempdir/backup-policy.json`
			Description := `--description=Protection Policy`
			BlackoutWindow := `--blackout-window=@tempdir/blackout-window.json`
			ExtendedRetention := `--extended-retention=@tempdir/extended-retention.json`
			RemoteTargetPolicy := `--remote-target-policy=@tempdir/remote-target-policy.json`
			CascadedTargetsConfig := `--cascaded-targets-config=@tempdir/cascaded-targets-config.json`
			RetryOptions := `--retry-options=@tempdir/retry-options.json`
			DataLock := `--data-lock=Compliance`
			Version := `--version=38`
			IsCBSEnabled := `--is-cbs-enabled=true`
			LastModificationTimeUsecs := `--last-modification-time-usecs=26`
			TemplateID := `--template-id=protection-policy-template`

			argsWithFiles := []string{
				ID,
				XIBMTenantID,
				Name,
				BackupPolicy,
				Description,
				BlackoutWindow,
				ExtendedRetention,
				RemoteTargetPolicy,
				CascadedTargetsConfig,
				RetryOptions,
				DataLock,
				Version,
				IsCBSEnabled,
				LastModificationTimeUsecs,
				TemplateID,
			}
			command.SetArgs(argsWithFiles)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for UpdateProtectionPolicy", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewUpdateProtectionPolicyCommandRunner(negativeFakeUtils, UpdateProtectionPolicyErrorSender{})
			command := backuprecoveryv1.GetUpdateProtectionPolicyCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("DeleteProtectionPolicy", func() {
		// put together mock arguments
		ID := `--id=testString`
		XIBMTenantID := `--xibm-tenant-id=tenantId`

		args := []string{
			ID,
			XIBMTenantID,
		}

		It("Puts together DeleteProtectionPolicy options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewDeleteProtectionPolicyCommandRunner(positiveFakeUtils, DeleteProtectionPolicyMockSender{})
			command := backuprecoveryv1.GetDeleteProtectionPolicyCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for DeleteProtectionPolicy", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewDeleteProtectionPolicyCommandRunner(negativeFakeUtils, DeleteProtectionPolicyErrorSender{})
			command := backuprecoveryv1.GetDeleteProtectionPolicyCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("GetProtectionGroups", func() {
		// put together mock arguments
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		RequestInitiatorType := `--request-initiator-type=UIUser`
		Ids := `--ids=protectionGroupId1`
		Names := `--names=policyName1`
		PolicyIds := `--policy-ids=policyId1`
		IncludeGroupsWithDatalockOnly := `--include-groups-with-datalock-only=true`
		Environments := `--environments=kPhysical,kSQL,kKubernetes,kOracle,kSAPHANA,kDB2`
		IsActive := `--is-active=true`
		IsDeleted := `--is-deleted=true`
		IsPaused := `--is-paused=true`
		LastRunLocalBackupStatus := `--last-run-local-backup-status=Accepted,Running,Canceled,Canceling,Failed,Missed,Succeeded,SucceededWithWarning,OnHold,Finalizing,Skipped,Paused`
		LastRunReplicationStatus := `--last-run-replication-status=Accepted,Running,Canceled,Canceling,Failed,Missed,Succeeded,SucceededWithWarning,OnHold,Finalizing,Skipped,Paused`
		LastRunArchivalStatus := `--last-run-archival-status=Accepted,Running,Canceled,Canceling,Failed,Missed,Succeeded,SucceededWithWarning,OnHold,Finalizing,Skipped,Paused`
		LastRunCloudSpinStatus := `--last-run-cloud-spin-status=Accepted,Running,Canceled,Canceling,Failed,Missed,Succeeded,SucceededWithWarning,OnHold,Finalizing,Skipped,Paused`
		LastRunAnyStatus := `--last-run-any-status=Accepted,Running,Canceled,Canceling,Failed,Missed,Succeeded,SucceededWithWarning,OnHold,Finalizing,Skipped,Paused`
		IsLastRunSlaViolated := `--is-last-run-sla-violated=true`
		IncludeLastRunInfo := `--include-last-run-info=true`
		PruneExcludedSourceIds := `--prune-excluded-source-ids=true`
		PruneSourceIds := `--prune-source-ids=true`
		UseCachedData := `--use-cached-data=true`
		SourceIds := `--source-ids=26,27`

		args := []string{
			XIBMTenantID,
			RequestInitiatorType,
			Ids,
			Names,
			PolicyIds,
			IncludeGroupsWithDatalockOnly,
			Environments,
			IsActive,
			IsDeleted,
			IsPaused,
			LastRunLocalBackupStatus,
			LastRunReplicationStatus,
			LastRunArchivalStatus,
			LastRunCloudSpinStatus,
			LastRunAnyStatus,
			IsLastRunSlaViolated,
			IncludeLastRunInfo,
			PruneExcludedSourceIds,
			PruneSourceIds,
			UseCachedData,
			SourceIds,
		}

		It("Puts together GetProtectionGroups options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetProtectionGroupsCommandRunner(positiveFakeUtils, GetProtectionGroupsMockSender{})
			command := backuprecoveryv1.GetGetProtectionGroupsCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for GetProtectionGroups", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetProtectionGroupsCommandRunner(negativeFakeUtils, GetProtectionGroupsErrorSender{})
			command := backuprecoveryv1.GetGetProtectionGroupsCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("CreateProtectionGroup", func() {
		// put together mock arguments
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		Name := `--name=create-protection-group`
		PolicyID := `--policy-id=xxxxxxxxxxxxxxxx:xxxxxxxxxxxxx:xx`
		Environment := `--environment=kPhysical`
		Priority := `--priority=kLow`
		Description := `--description=Protection Group`
		StartTime := `--start-time={"hour": 0, "minute": 0, "timeZone": "America/Los_Angeles"}`
		EndTimeUsecs := `--end-time-usecs=26`
		LastModifiedTimestampUsecs := `--last-modified-timestamp-usecs=26`
		AlertPolicy := `--alert-policy={"backupRunStatus": ["kSuccess","kFailure","kSlaViolation","kWarning"], "alertTargets": [{"emailAddress": "alert1@domain.com", "language": "en-us", "recipientType": "kTo"}], "raiseObjectLevelFailureAlert": true, "raiseObjectLevelFailureAlertAfterLastAttempt": true, "raiseObjectLevelFailureAlertAfterEachAttempt": true}`
		Sla := `--sla=[{"backupRunType": "kIncremental", "slaMinutes": 1}]`
		QosPolicy := `--qos-policy=kBackupHDD`
		AbortInBlackouts := `--abort-in-blackouts=true`
		PauseInBlackouts := `--pause-in-blackouts=true`
		IsPaused := `--is-paused=true`
		PausedNote := `--paused-note=testString`
		AdvancedConfigs := `--advanced-configs=[{"key": "configKey", "value": "configValue"}]`
		Db2Params := `--db2-params={"backupJobArguments": [{"key": "configKey", "value": "configValue"}], "concurrency": 8, "excludeObjectIds": [26,27], "mounts": 1, "objects": [{"id": 26, "name": "testString"}], "sourceId": 26}`
		OracleParams := `--oracle-params={"fullAutoKillTimeoutSecs": 26, "incrAutoKillTimeoutSecs": 26, "logAutoKillTimeoutSecs": 26, "nfsProtocol": "kNoProtocol", "objects": [{"dbParams": [{"databaseId": 26, "dbChannels": [{"archiveLogRetentionDays": 38, "archiveLogRetentionHours": 38, "credentials": {"username": "testString", "password": "testString"}, "databaseNodeList": [{"channelCount": 38, "hostId": "testString", "port": 26, "sbtHostParams": {"sbtLibraryPath": "testString", "viewFsPath": "testString", "vipList": ["testString","anotherTestString"], "vlanInfoList": [{"gateway": "testString", "id": 38, "ipList": ["testString","anotherTestString"], "subnetIp": "testString"}]}}], "databaseUniqueName": "testString", "databaseUuid": "testString", "defaultChannelCount": 38, "dgRoleBasedBackup": {"allowBackupArchivelogOnAnyRole": false, "backupOnDgRole": "kPrimary"}, "enableDgPrimaryBackup": true, "maxHostCount": 38, "rmanBackupType": "kImageCopy"}]}], "sourceId": 26}], "persistMountpoints": true, "prePostScript": {"preScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true, "continueOnError": true}, "postScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true}}, "vlanParams": {"disableVlan": true, "interfaceName": "testString", "vlanId": 38}}`
		SapHanaParams := `--sap-hana-params={"concurrency": 8, "delta": "testString", "excludeObjectIds": [26,27], "objects": [{"id": 26, "name": "testString"}], "sourceId": 26}`
		PhysicalParams := `--physical-params={"protectionType": "kFile", "volumeProtectionTypeParams": {"objects": [{"id": 3, "volumeGuids": ["volumeGuid1"], "enableSystemBackup": true, "excludedVssWriters": ["writerName1","writerName2"]}], "indexingPolicy": {"enableIndexing": true, "includePaths": ["~/dir1"], "excludePaths": ["~/dir2"]}, "performSourceSideDeduplication": true, "quiesce": true, "continueOnQuiesceFailure": true, "incrementalBackupAfterRestart": true, "prePostScript": {"preScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true, "continueOnError": true}, "postScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true}}, "dedupExclusionSourceIds": [26,27], "excludedVssWriters": ["writerName1","writerName2"], "cobmrBackup": true}, "fileProtectionTypeParams": {"excludedVssWriters": ["writerName1","writerName2"], "objects": [{"excludedVssWriters": ["writerName1","writerName2"], "id": 2, "filePaths": [{"includedPath": "~/dir1/", "excludedPaths": ["~/dir2"], "skipNestedVolumes": true}], "usesPathLevelSkipNestedVolumeSetting": true, "nestedVolumeTypesToSkip": ["volume1"], "followNasSymlinkTarget": true, "metadataFilePath": "~/dir3"}], "indexingPolicy": {"enableIndexing": true, "includePaths": ["~/dir1"], "excludePaths": ["~/dir2"]}, "performSourceSideDeduplication": true, "performBrickBasedDeduplication": true, "taskTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "quiesce": true, "continueOnQuiesceFailure": true, "cobmrBackup": true, "prePostScript": {"preScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true, "continueOnError": true}, "postScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true}}, "dedupExclusionSourceIds": [26,27], "globalExcludePaths": ["~/dir1"], "globalExcludeFS": ["~/dir2"], "ignorableErrors": ["kEOF","kNonExistent"], "allowParallelRuns": true}}`
		MssqlParams := `--mssql-params={"fileProtectionTypeParams": {"aagBackupPreferenceType": "kPrimaryReplicaOnly", "advancedSettings": {"clonedDbBackupStatus": "kError", "dbBackupIfNotOnlineStatus": "kError", "missingDbBackupStatus": "kError", "offlineRestoringDbBackupStatus": "kError", "readOnlyDbBackupStatus": "kError", "reportAllNonAutoprotectDbErrors": "kError"}, "backupSystemDbs": true, "excludeFilters": [{"filterString": "filterString", "isRegularExpression": false}], "fullBackupsCopyOnly": true, "logBackupNumStreams": 38, "logBackupWithClause": "backupWithClause", "prePostScript": {"preScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true, "continueOnError": true}, "postScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true}}, "useAagPreferencesFromServer": true, "userDbBackupPreferenceType": "kBackupAllDatabases", "additionalHostParams": [{"disableSourceSideDeduplication": true, "hostId": 26}], "objects": [{"id": 6}], "performSourceSideDeduplication": true}, "nativeProtectionTypeParams": {"aagBackupPreferenceType": "kPrimaryReplicaOnly", "advancedSettings": {"clonedDbBackupStatus": "kError", "dbBackupIfNotOnlineStatus": "kError", "missingDbBackupStatus": "kError", "offlineRestoringDbBackupStatus": "kError", "readOnlyDbBackupStatus": "kError", "reportAllNonAutoprotectDbErrors": "kError"}, "backupSystemDbs": true, "excludeFilters": [{"filterString": "filterString", "isRegularExpression": false}], "fullBackupsCopyOnly": true, "logBackupNumStreams": 38, "logBackupWithClause": "backupWithClause", "prePostScript": {"preScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true, "continueOnError": true}, "postScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true}}, "useAagPreferencesFromServer": true, "userDbBackupPreferenceType": "kBackupAllDatabases", "numStreams": 38, "objects": [{"id": 6}], "withClause": "withClause"}, "protectionType": "kFile", "volumeProtectionTypeParams": {"aagBackupPreferenceType": "kPrimaryReplicaOnly", "advancedSettings": {"clonedDbBackupStatus": "kError", "dbBackupIfNotOnlineStatus": "kError", "missingDbBackupStatus": "kError", "offlineRestoringDbBackupStatus": "kError", "readOnlyDbBackupStatus": "kError", "reportAllNonAutoprotectDbErrors": "kError"}, "backupSystemDbs": true, "excludeFilters": [{"filterString": "filterString", "isRegularExpression": false}], "fullBackupsCopyOnly": true, "logBackupNumStreams": 38, "logBackupWithClause": "backupWithClause", "prePostScript": {"preScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true, "continueOnError": true}, "postScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true}}, "useAagPreferencesFromServer": true, "userDbBackupPreferenceType": "kBackupAllDatabases", "additionalHostParams": [{"enableSystemBackup": true, "hostId": 8, "volumeGuids": ["volumeGuid1"]}], "backupDbVolumesOnly": true, "incrementalBackupAfterRestart": true, "indexingPolicy": {"enableIndexing": true, "includePaths": ["~/dir1"], "excludePaths": ["~/dir2"]}, "objects": [{"id": 6}]}}`
		KubernetesParams := `--kubernetes-params={"clusterScopedResourceInclusionPolicy": "kIncludeAll", "enableIndexing": true, "excludeLabelIds": [26,27,26,27],[26,27, 26,27], "excludeObjectIds": [26,27], "excludeParams": {"labelCombinationMethod": "AND", "labelFilterEntityType": "kPersistentVolumeClaim", "labelVector": [{}], "objects": [26,27], "selectedResources": [{"apiGroup": "testString", "isClusterScoped": true, "kind": "testString", "name": "testString", "resourceList": [{"entityId": 26, "name": "testString"}], "version": "testString"}]}, "includeParams": {"labelCombinationMethod": "AND", "labelFilterEntityType": "kPersistentVolumeClaim", "labelVector": [{}], "objects": [26,27], "selectedResources": [{"apiGroup": "testString", "isClusterScoped": true, "kind": "testString", "name": "testString", "resourceList": [{"entityId": 26, "name": "testString"}], "version": "testString"}]}, "labelIds": [26,27,26,27],[26,27, 26,27], "leverageCSISnapshot": true, "nonSnapshotBackup": true, "objects": [{"backupOnlyPvc": true, "excludeParams": {"labelCombinationMethod": "AND", "labelFilterEntityType": "kPersistentVolumeClaim", "labelVector": [{}], "objects": [26,27], "selectedResources": [{"apiGroup": "testString", "isClusterScoped": true, "kind": "testString", "name": "testString", "resourceList": [{"entityId": 26, "name": "testString"}], "version": "testString"}]}, "excludePvcs": [{}], "excludedResources": ["testString","anotherTestString"], "failBackupOnHookFailure": true, "id": 26, "includeParams": {"labelCombinationMethod": "AND", "labelFilterEntityType": "kPersistentVolumeClaim", "labelVector": [{}], "objects": [26,27], "selectedResources": [{"apiGroup": "testString", "isClusterScoped": true, "kind": "testString", "name": "testString", "resourceList": [{"entityId": 26, "name": "testString"}], "version": "testString"}]}, "includePvcs": [{}], "includedResources": ["testString","anotherTestString"], "quiesceGroups": [{"quiesceMode": "kQuiesceTogether", "quiesceRules": [{"podSelectorLabels": [{}], "postSnapshotHooks": [{"commands": ["testString","anotherTestString"], "container": "testString", "failOnError": true, "timeout": 26}], "preSnapshotHooks": [{"commands": ["testString","anotherTestString"], "container": "testString", "failOnError": true, "timeout": 26}]}]}]}], "snapshotTimeoutSeconds": 38, "vlanParams": {"disableVlan": true, "interfaceName": "testString", "vlanId": 38}, "volumeBackupFailure": true}`

		args := []string{
			XIBMTenantID,
			Name,
			PolicyID,
			Environment,
			Priority,
			Description,
			StartTime,
			EndTimeUsecs,
			LastModifiedTimestampUsecs,
			AlertPolicy,
			Sla,
			QosPolicy,
			AbortInBlackouts,
			PauseInBlackouts,
			IsPaused,
			PausedNote,
			AdvancedConfigs,
			Db2Params,
			OracleParams,
			SapHanaParams,
			PhysicalParams,
			MssqlParams,
			KubernetesParams,
		}

		It("Puts together CreateProtectionGroup options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewCreateProtectionGroupCommandRunner(positiveFakeUtils, CreateProtectionGroupMockSender{})
			command := backuprecoveryv1.GetCreateProtectionGroupCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Reads JSON strings from a file when argument starts with @ symbol", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewCreateProtectionGroupCommandRunner(positiveFakeUtils, CreateProtectionGroupMockSender{})
			command := backuprecoveryv1.GetCreateProtectionGroupCommand(runner)

			// Set up files for all arguments that support reading a JSON string from a file.
			defer GinkgoRecover()
			StartTimeContents := []byte(`{"hour": 0, "minute": 0, "timeZone": "America/Los_Angeles"}`)
			StartTimeFileErr := os.WriteFile("tempdir/start-time.json", StartTimeContents, 0644)
			if StartTimeFileErr != nil {
				Fail(StartTimeFileErr.Error())
			}
			AlertPolicyContents := []byte(`{"backupRunStatus": ["kSuccess","kFailure","kSlaViolation","kWarning"], "alertTargets": [{"emailAddress": "alert1@domain.com", "language": "en-us", "recipientType": "kTo"}], "raiseObjectLevelFailureAlert": true, "raiseObjectLevelFailureAlertAfterLastAttempt": true, "raiseObjectLevelFailureAlertAfterEachAttempt": true}`)
			AlertPolicyFileErr := os.WriteFile("tempdir/alert-policy.json", AlertPolicyContents, 0644)
			if AlertPolicyFileErr != nil {
				Fail(AlertPolicyFileErr.Error())
			}
			SlaContents := []byte(`[{"backupRunType": "kIncremental", "slaMinutes": 1}]`)
			SlaFileErr := os.WriteFile("tempdir/sla.json", SlaContents, 0644)
			if SlaFileErr != nil {
				Fail(SlaFileErr.Error())
			}
			AdvancedConfigsContents := []byte(`[{"key": "configKey", "value": "configValue"}]`)
			AdvancedConfigsFileErr := os.WriteFile("tempdir/advanced-configs.json", AdvancedConfigsContents, 0644)
			if AdvancedConfigsFileErr != nil {
				Fail(AdvancedConfigsFileErr.Error())
			}
			Db2ParamsContents := []byte(`{"backupJobArguments": [{"key": "configKey", "value": "configValue"}], "concurrency": 8, "excludeObjectIds": [26,27], "mounts": 1, "objects": [{"id": 26, "name": "testString"}], "sourceId": 26}`)
			Db2ParamsFileErr := os.WriteFile("tempdir/db2-params.json", Db2ParamsContents, 0644)
			if Db2ParamsFileErr != nil {
				Fail(Db2ParamsFileErr.Error())
			}
			OracleParamsContents := []byte(`{"fullAutoKillTimeoutSecs": 26, "incrAutoKillTimeoutSecs": 26, "logAutoKillTimeoutSecs": 26, "nfsProtocol": "kNoProtocol", "objects": [{"dbParams": [{"databaseId": 26, "dbChannels": [{"archiveLogRetentionDays": 38, "archiveLogRetentionHours": 38, "credentials": {"username": "testString", "password": "testString"}, "databaseNodeList": [{"channelCount": 38, "hostId": "testString", "port": 26, "sbtHostParams": {"sbtLibraryPath": "testString", "viewFsPath": "testString", "vipList": ["testString","anotherTestString"], "vlanInfoList": [{"gateway": "testString", "id": 38, "ipList": ["testString","anotherTestString"], "subnetIp": "testString"}]}}], "databaseUniqueName": "testString", "databaseUuid": "testString", "defaultChannelCount": 38, "dgRoleBasedBackup": {"allowBackupArchivelogOnAnyRole": false, "backupOnDgRole": "kPrimary"}, "enableDgPrimaryBackup": true, "maxHostCount": 38, "rmanBackupType": "kImageCopy"}]}], "sourceId": 26}], "persistMountpoints": true, "prePostScript": {"preScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true, "continueOnError": true}, "postScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true}}, "vlanParams": {"disableVlan": true, "interfaceName": "testString", "vlanId": 38}}`)
			OracleParamsFileErr := os.WriteFile("tempdir/oracle-params.json", OracleParamsContents, 0644)
			if OracleParamsFileErr != nil {
				Fail(OracleParamsFileErr.Error())
			}
			SapHanaParamsContents := []byte(`{"concurrency": 8, "delta": "testString", "excludeObjectIds": [26,27], "objects": [{"id": 26, "name": "testString"}], "sourceId": 26}`)
			SapHanaParamsFileErr := os.WriteFile("tempdir/sap-hana-params.json", SapHanaParamsContents, 0644)
			if SapHanaParamsFileErr != nil {
				Fail(SapHanaParamsFileErr.Error())
			}
			PhysicalParamsContents := []byte(`{"protectionType": "kFile", "volumeProtectionTypeParams": {"objects": [{"id": 3, "volumeGuids": ["volumeGuid1"], "enableSystemBackup": true, "excludedVssWriters": ["writerName1","writerName2"]}], "indexingPolicy": {"enableIndexing": true, "includePaths": ["~/dir1"], "excludePaths": ["~/dir2"]}, "performSourceSideDeduplication": true, "quiesce": true, "continueOnQuiesceFailure": true, "incrementalBackupAfterRestart": true, "prePostScript": {"preScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true, "continueOnError": true}, "postScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true}}, "dedupExclusionSourceIds": [26,27], "excludedVssWriters": ["writerName1","writerName2"], "cobmrBackup": true}, "fileProtectionTypeParams": {"excludedVssWriters": ["writerName1","writerName2"], "objects": [{"excludedVssWriters": ["writerName1","writerName2"], "id": 2, "filePaths": [{"includedPath": "~/dir1/", "excludedPaths": ["~/dir2"], "skipNestedVolumes": true}], "usesPathLevelSkipNestedVolumeSetting": true, "nestedVolumeTypesToSkip": ["volume1"], "followNasSymlinkTarget": true, "metadataFilePath": "~/dir3"}], "indexingPolicy": {"enableIndexing": true, "includePaths": ["~/dir1"], "excludePaths": ["~/dir2"]}, "performSourceSideDeduplication": true, "performBrickBasedDeduplication": true, "taskTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "quiesce": true, "continueOnQuiesceFailure": true, "cobmrBackup": true, "prePostScript": {"preScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true, "continueOnError": true}, "postScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true}}, "dedupExclusionSourceIds": [26,27], "globalExcludePaths": ["~/dir1"], "globalExcludeFS": ["~/dir2"], "ignorableErrors": ["kEOF","kNonExistent"], "allowParallelRuns": true}}`)
			PhysicalParamsFileErr := os.WriteFile("tempdir/physical-params.json", PhysicalParamsContents, 0644)
			if PhysicalParamsFileErr != nil {
				Fail(PhysicalParamsFileErr.Error())
			}
			MssqlParamsContents := []byte(`{"fileProtectionTypeParams": {"aagBackupPreferenceType": "kPrimaryReplicaOnly", "advancedSettings": {"clonedDbBackupStatus": "kError", "dbBackupIfNotOnlineStatus": "kError", "missingDbBackupStatus": "kError", "offlineRestoringDbBackupStatus": "kError", "readOnlyDbBackupStatus": "kError", "reportAllNonAutoprotectDbErrors": "kError"}, "backupSystemDbs": true, "excludeFilters": [{"filterString": "filterString", "isRegularExpression": false}], "fullBackupsCopyOnly": true, "logBackupNumStreams": 38, "logBackupWithClause": "backupWithClause", "prePostScript": {"preScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true, "continueOnError": true}, "postScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true}}, "useAagPreferencesFromServer": true, "userDbBackupPreferenceType": "kBackupAllDatabases", "additionalHostParams": [{"disableSourceSideDeduplication": true, "hostId": 26}], "objects": [{"id": 6}], "performSourceSideDeduplication": true}, "nativeProtectionTypeParams": {"aagBackupPreferenceType": "kPrimaryReplicaOnly", "advancedSettings": {"clonedDbBackupStatus": "kError", "dbBackupIfNotOnlineStatus": "kError", "missingDbBackupStatus": "kError", "offlineRestoringDbBackupStatus": "kError", "readOnlyDbBackupStatus": "kError", "reportAllNonAutoprotectDbErrors": "kError"}, "backupSystemDbs": true, "excludeFilters": [{"filterString": "filterString", "isRegularExpression": false}], "fullBackupsCopyOnly": true, "logBackupNumStreams": 38, "logBackupWithClause": "backupWithClause", "prePostScript": {"preScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true, "continueOnError": true}, "postScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true}}, "useAagPreferencesFromServer": true, "userDbBackupPreferenceType": "kBackupAllDatabases", "numStreams": 38, "objects": [{"id": 6}], "withClause": "withClause"}, "protectionType": "kFile", "volumeProtectionTypeParams": {"aagBackupPreferenceType": "kPrimaryReplicaOnly", "advancedSettings": {"clonedDbBackupStatus": "kError", "dbBackupIfNotOnlineStatus": "kError", "missingDbBackupStatus": "kError", "offlineRestoringDbBackupStatus": "kError", "readOnlyDbBackupStatus": "kError", "reportAllNonAutoprotectDbErrors": "kError"}, "backupSystemDbs": true, "excludeFilters": [{"filterString": "filterString", "isRegularExpression": false}], "fullBackupsCopyOnly": true, "logBackupNumStreams": 38, "logBackupWithClause": "backupWithClause", "prePostScript": {"preScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true, "continueOnError": true}, "postScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true}}, "useAagPreferencesFromServer": true, "userDbBackupPreferenceType": "kBackupAllDatabases", "additionalHostParams": [{"enableSystemBackup": true, "hostId": 8, "volumeGuids": ["volumeGuid1"]}], "backupDbVolumesOnly": true, "incrementalBackupAfterRestart": true, "indexingPolicy": {"enableIndexing": true, "includePaths": ["~/dir1"], "excludePaths": ["~/dir2"]}, "objects": [{"id": 6}]}}`)
			MssqlParamsFileErr := os.WriteFile("tempdir/mssql-params.json", MssqlParamsContents, 0644)
			if MssqlParamsFileErr != nil {
				Fail(MssqlParamsFileErr.Error())
			}
			KubernetesParamsContents := []byte(`{"clusterScopedResourceInclusionPolicy": "kIncludeAll", "enableIndexing": true, "excludeLabelIds": [26,27,26,27],[26,27, 26,27], "excludeObjectIds": [26,27], "excludeParams": {"labelCombinationMethod": "AND", "labelFilterEntityType": "kPersistentVolumeClaim", "labelVector": [{}], "objects": [26,27], "selectedResources": [{"apiGroup": "testString", "isClusterScoped": true, "kind": "testString", "name": "testString", "resourceList": [{"entityId": 26, "name": "testString"}], "version": "testString"}]}, "includeParams": {"labelCombinationMethod": "AND", "labelFilterEntityType": "kPersistentVolumeClaim", "labelVector": [{}], "objects": [26,27], "selectedResources": [{"apiGroup": "testString", "isClusterScoped": true, "kind": "testString", "name": "testString", "resourceList": [{"entityId": 26, "name": "testString"}], "version": "testString"}]}, "labelIds": [26,27,26,27],[26,27, 26,27], "leverageCSISnapshot": true, "nonSnapshotBackup": true, "objects": [{"backupOnlyPvc": true, "excludeParams": {"labelCombinationMethod": "AND", "labelFilterEntityType": "kPersistentVolumeClaim", "labelVector": [{}], "objects": [26,27], "selectedResources": [{"apiGroup": "testString", "isClusterScoped": true, "kind": "testString", "name": "testString", "resourceList": [{"entityId": 26, "name": "testString"}], "version": "testString"}]}, "excludePvcs": [{}], "excludedResources": ["testString","anotherTestString"], "failBackupOnHookFailure": true, "id": 26, "includeParams": {"labelCombinationMethod": "AND", "labelFilterEntityType": "kPersistentVolumeClaim", "labelVector": [{}], "objects": [26,27], "selectedResources": [{"apiGroup": "testString", "isClusterScoped": true, "kind": "testString", "name": "testString", "resourceList": [{"entityId": 26, "name": "testString"}], "version": "testString"}]}, "includePvcs": [{}], "includedResources": ["testString","anotherTestString"], "quiesceGroups": [{"quiesceMode": "kQuiesceTogether", "quiesceRules": [{"podSelectorLabels": [{}], "postSnapshotHooks": [{"commands": ["testString","anotherTestString"], "container": "testString", "failOnError": true, "timeout": 26}], "preSnapshotHooks": [{"commands": ["testString","anotherTestString"], "container": "testString", "failOnError": true, "timeout": 26}]}]}]}], "snapshotTimeoutSeconds": 38, "vlanParams": {"disableVlan": true, "interfaceName": "testString", "vlanId": 38}, "volumeBackupFailure": true}`)
			KubernetesParamsFileErr := os.WriteFile("tempdir/kubernetes-params.json", KubernetesParamsContents, 0644)
			if KubernetesParamsFileErr != nil {
				Fail(KubernetesParamsFileErr.Error())
			}

			XIBMTenantID := `--xibm-tenant-id=tenantId`
			Name := `--name=create-protection-group`
			PolicyID := `--policy-id=xxxxxxxxxxxxxxxx:xxxxxxxxxxxxx:xx`
			Environment := `--environment=kPhysical`
			Priority := `--priority=kLow`
			Description := `--description=Protection Group`
			StartTime := `--start-time=@tempdir/start-time.json`
			EndTimeUsecs := `--end-time-usecs=26`
			LastModifiedTimestampUsecs := `--last-modified-timestamp-usecs=26`
			AlertPolicy := `--alert-policy=@tempdir/alert-policy.json`
			Sla := `--sla=@tempdir/sla.json`
			QosPolicy := `--qos-policy=kBackupHDD`
			AbortInBlackouts := `--abort-in-blackouts=true`
			PauseInBlackouts := `--pause-in-blackouts=true`
			IsPaused := `--is-paused=true`
			PausedNote := `--paused-note=testString`
			AdvancedConfigs := `--advanced-configs=@tempdir/advanced-configs.json`
			Db2Params := `--db2-params=@tempdir/db2-params.json`
			OracleParams := `--oracle-params=@tempdir/oracle-params.json`
			SapHanaParams := `--sap-hana-params=@tempdir/sap-hana-params.json`
			PhysicalParams := `--physical-params=@tempdir/physical-params.json`
			MssqlParams := `--mssql-params=@tempdir/mssql-params.json`
			KubernetesParams := `--kubernetes-params=@tempdir/kubernetes-params.json`

			argsWithFiles := []string{
				XIBMTenantID,
				Name,
				PolicyID,
				Environment,
				Priority,
				Description,
				StartTime,
				EndTimeUsecs,
				LastModifiedTimestampUsecs,
				AlertPolicy,
				Sla,
				QosPolicy,
				AbortInBlackouts,
				PauseInBlackouts,
				IsPaused,
				PausedNote,
				AdvancedConfigs,
				Db2Params,
				OracleParams,
				SapHanaParams,
				PhysicalParams,
				MssqlParams,
				KubernetesParams,
			}
			command.SetArgs(argsWithFiles)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for CreateProtectionGroup", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewCreateProtectionGroupCommandRunner(negativeFakeUtils, CreateProtectionGroupErrorSender{})
			command := backuprecoveryv1.GetCreateProtectionGroupCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("GetProtectionGroupByID", func() {
		// put together mock arguments
		ID := `--id=testString`
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		RequestInitiatorType := `--request-initiator-type=UIUser`
		IncludeLastRunInfo := `--include-last-run-info=true`
		PruneExcludedSourceIds := `--prune-excluded-source-ids=true`
		PruneSourceIds := `--prune-source-ids=true`

		args := []string{
			ID,
			XIBMTenantID,
			RequestInitiatorType,
			IncludeLastRunInfo,
			PruneExcludedSourceIds,
			PruneSourceIds,
		}

		It("Puts together GetProtectionGroupByID options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetProtectionGroupByIDCommandRunner(positiveFakeUtils, GetProtectionGroupByIDMockSender{})
			command := backuprecoveryv1.GetGetProtectionGroupByIDCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for GetProtectionGroupByID", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetProtectionGroupByIDCommandRunner(negativeFakeUtils, GetProtectionGroupByIDErrorSender{})
			command := backuprecoveryv1.GetGetProtectionGroupByIDCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("UpdateProtectionGroup", func() {
		// put together mock arguments
		ID := `--id=testString`
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		Name := `--name=update-protection-group`
		PolicyID := `--policy-id=xxxxxxxxxxxxxxxx:xxxxxxxxxxxxx:xx`
		Environment := `--environment=kPhysical`
		Priority := `--priority=kLow`
		Description := `--description=Protection Group`
		StartTime := `--start-time={"hour": 0, "minute": 0, "timeZone": "America/Los_Angeles"}`
		EndTimeUsecs := `--end-time-usecs=26`
		LastModifiedTimestampUsecs := `--last-modified-timestamp-usecs=26`
		AlertPolicy := `--alert-policy={"backupRunStatus": ["kSuccess","kFailure","kSlaViolation","kWarning"], "alertTargets": [{"emailAddress": "alert1@domain.com", "language": "en-us", "recipientType": "kTo"}], "raiseObjectLevelFailureAlert": true, "raiseObjectLevelFailureAlertAfterLastAttempt": true, "raiseObjectLevelFailureAlertAfterEachAttempt": true}`
		Sla := `--sla=[{"backupRunType": "kIncremental", "slaMinutes": 1}]`
		QosPolicy := `--qos-policy=kBackupHDD`
		AbortInBlackouts := `--abort-in-blackouts=true`
		PauseInBlackouts := `--pause-in-blackouts=true`
		IsPaused := `--is-paused=true`
		PausedNote := `--paused-note=testString`
		AdvancedConfigs := `--advanced-configs=[{"key": "configKey", "value": "configValue"}]`
		Db2Params := `--db2-params={"backupJobArguments": [{"key": "configKey", "value": "configValue"}], "concurrency": 8, "excludeObjectIds": [26,27], "mounts": 1, "objects": [{"id": 26, "name": "testString"}], "sourceId": 26}`
		OracleParams := `--oracle-params={"fullAutoKillTimeoutSecs": 26, "incrAutoKillTimeoutSecs": 26, "logAutoKillTimeoutSecs": 26, "nfsProtocol": "kNoProtocol", "objects": [{"dbParams": [{"databaseId": 26, "dbChannels": [{"archiveLogRetentionDays": 38, "archiveLogRetentionHours": 38, "credentials": {"username": "testString", "password": "testString"}, "databaseNodeList": [{"channelCount": 38, "hostId": "testString", "port": 26, "sbtHostParams": {"sbtLibraryPath": "testString", "viewFsPath": "testString", "vipList": ["testString","anotherTestString"], "vlanInfoList": [{"gateway": "testString", "id": 38, "ipList": ["testString","anotherTestString"], "subnetIp": "testString"}]}}], "databaseUniqueName": "testString", "databaseUuid": "testString", "defaultChannelCount": 38, "dgRoleBasedBackup": {"allowBackupArchivelogOnAnyRole": false, "backupOnDgRole": "kPrimary"}, "enableDgPrimaryBackup": true, "maxHostCount": 38, "rmanBackupType": "kImageCopy"}]}], "sourceId": 26}], "persistMountpoints": true, "prePostScript": {"preScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true, "continueOnError": true}, "postScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true}}, "vlanParams": {"disableVlan": true, "interfaceName": "testString", "vlanId": 38}}`
		SapHanaParams := `--sap-hana-params={"concurrency": 8, "delta": "testString", "excludeObjectIds": [26,27], "objects": [{"id": 26, "name": "testString"}], "sourceId": 26}`
		PhysicalParams := `--physical-params={"protectionType": "kFile", "volumeProtectionTypeParams": {"objects": [{"id": 3, "volumeGuids": ["volumeGuid1"], "enableSystemBackup": true, "excludedVssWriters": ["writerName1","writerName2"]}], "indexingPolicy": {"enableIndexing": true, "includePaths": ["~/dir1"], "excludePaths": ["~/dir2"]}, "performSourceSideDeduplication": true, "quiesce": true, "continueOnQuiesceFailure": true, "incrementalBackupAfterRestart": true, "prePostScript": {"preScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true, "continueOnError": true}, "postScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true}}, "dedupExclusionSourceIds": [26,27], "excludedVssWriters": ["writerName1","writerName2"], "cobmrBackup": true}, "fileProtectionTypeParams": {"excludedVssWriters": ["writerName1","writerName2"], "objects": [{"excludedVssWriters": ["writerName1","writerName2"], "id": 2, "filePaths": [{"includedPath": "~/dir1/", "excludedPaths": ["~/dir2"], "skipNestedVolumes": true}], "usesPathLevelSkipNestedVolumeSetting": true, "nestedVolumeTypesToSkip": ["volume1"], "followNasSymlinkTarget": true, "metadataFilePath": "~/dir3"}], "indexingPolicy": {"enableIndexing": true, "includePaths": ["~/dir1"], "excludePaths": ["~/dir2"]}, "performSourceSideDeduplication": true, "performBrickBasedDeduplication": true, "taskTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "quiesce": true, "continueOnQuiesceFailure": true, "cobmrBackup": true, "prePostScript": {"preScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true, "continueOnError": true}, "postScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true}}, "dedupExclusionSourceIds": [26,27], "globalExcludePaths": ["~/dir1"], "globalExcludeFS": ["~/dir2"], "ignorableErrors": ["kEOF","kNonExistent"], "allowParallelRuns": true}}`
		MssqlParams := `--mssql-params={"fileProtectionTypeParams": {"aagBackupPreferenceType": "kPrimaryReplicaOnly", "advancedSettings": {"clonedDbBackupStatus": "kError", "dbBackupIfNotOnlineStatus": "kError", "missingDbBackupStatus": "kError", "offlineRestoringDbBackupStatus": "kError", "readOnlyDbBackupStatus": "kError", "reportAllNonAutoprotectDbErrors": "kError"}, "backupSystemDbs": true, "excludeFilters": [{"filterString": "filterString", "isRegularExpression": false}], "fullBackupsCopyOnly": true, "logBackupNumStreams": 38, "logBackupWithClause": "backupWithClause", "prePostScript": {"preScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true, "continueOnError": true}, "postScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true}}, "useAagPreferencesFromServer": true, "userDbBackupPreferenceType": "kBackupAllDatabases", "additionalHostParams": [{"disableSourceSideDeduplication": true, "hostId": 26}], "objects": [{"id": 6}], "performSourceSideDeduplication": true}, "nativeProtectionTypeParams": {"aagBackupPreferenceType": "kPrimaryReplicaOnly", "advancedSettings": {"clonedDbBackupStatus": "kError", "dbBackupIfNotOnlineStatus": "kError", "missingDbBackupStatus": "kError", "offlineRestoringDbBackupStatus": "kError", "readOnlyDbBackupStatus": "kError", "reportAllNonAutoprotectDbErrors": "kError"}, "backupSystemDbs": true, "excludeFilters": [{"filterString": "filterString", "isRegularExpression": false}], "fullBackupsCopyOnly": true, "logBackupNumStreams": 38, "logBackupWithClause": "backupWithClause", "prePostScript": {"preScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true, "continueOnError": true}, "postScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true}}, "useAagPreferencesFromServer": true, "userDbBackupPreferenceType": "kBackupAllDatabases", "numStreams": 38, "objects": [{"id": 6}], "withClause": "withClause"}, "protectionType": "kFile", "volumeProtectionTypeParams": {"aagBackupPreferenceType": "kPrimaryReplicaOnly", "advancedSettings": {"clonedDbBackupStatus": "kError", "dbBackupIfNotOnlineStatus": "kError", "missingDbBackupStatus": "kError", "offlineRestoringDbBackupStatus": "kError", "readOnlyDbBackupStatus": "kError", "reportAllNonAutoprotectDbErrors": "kError"}, "backupSystemDbs": true, "excludeFilters": [{"filterString": "filterString", "isRegularExpression": false}], "fullBackupsCopyOnly": true, "logBackupNumStreams": 38, "logBackupWithClause": "backupWithClause", "prePostScript": {"preScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true, "continueOnError": true}, "postScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true}}, "useAagPreferencesFromServer": true, "userDbBackupPreferenceType": "kBackupAllDatabases", "additionalHostParams": [{"enableSystemBackup": true, "hostId": 8, "volumeGuids": ["volumeGuid1"]}], "backupDbVolumesOnly": true, "incrementalBackupAfterRestart": true, "indexingPolicy": {"enableIndexing": true, "includePaths": ["~/dir1"], "excludePaths": ["~/dir2"]}, "objects": [{"id": 6}]}}`
		KubernetesParams := `--kubernetes-params={"clusterScopedResourceInclusionPolicy": "kIncludeAll", "enableIndexing": true, "excludeLabelIds": [26,27,26,27],[26,27, 26,27], "excludeObjectIds": [26,27], "excludeParams": {"labelCombinationMethod": "AND", "labelFilterEntityType": "kPersistentVolumeClaim", "labelVector": [{}], "objects": [26,27], "selectedResources": [{"apiGroup": "testString", "isClusterScoped": true, "kind": "testString", "name": "testString", "resourceList": [{"entityId": 26, "name": "testString"}], "version": "testString"}]}, "includeParams": {"labelCombinationMethod": "AND", "labelFilterEntityType": "kPersistentVolumeClaim", "labelVector": [{}], "objects": [26,27], "selectedResources": [{"apiGroup": "testString", "isClusterScoped": true, "kind": "testString", "name": "testString", "resourceList": [{"entityId": 26, "name": "testString"}], "version": "testString"}]}, "labelIds": [26,27,26,27],[26,27, 26,27], "leverageCSISnapshot": true, "nonSnapshotBackup": true, "objects": [{"backupOnlyPvc": true, "excludeParams": {"labelCombinationMethod": "AND", "labelFilterEntityType": "kPersistentVolumeClaim", "labelVector": [{}], "objects": [26,27], "selectedResources": [{"apiGroup": "testString", "isClusterScoped": true, "kind": "testString", "name": "testString", "resourceList": [{"entityId": 26, "name": "testString"}], "version": "testString"}]}, "excludePvcs": [{}], "excludedResources": ["testString","anotherTestString"], "failBackupOnHookFailure": true, "id": 26, "includeParams": {"labelCombinationMethod": "AND", "labelFilterEntityType": "kPersistentVolumeClaim", "labelVector": [{}], "objects": [26,27], "selectedResources": [{"apiGroup": "testString", "isClusterScoped": true, "kind": "testString", "name": "testString", "resourceList": [{"entityId": 26, "name": "testString"}], "version": "testString"}]}, "includePvcs": [{}], "includedResources": ["testString","anotherTestString"], "quiesceGroups": [{"quiesceMode": "kQuiesceTogether", "quiesceRules": [{"podSelectorLabels": [{}], "postSnapshotHooks": [{"commands": ["testString","anotherTestString"], "container": "testString", "failOnError": true, "timeout": 26}], "preSnapshotHooks": [{"commands": ["testString","anotherTestString"], "container": "testString", "failOnError": true, "timeout": 26}]}]}]}], "snapshotTimeoutSeconds": 38, "vlanParams": {"disableVlan": true, "interfaceName": "testString", "vlanId": 38}, "volumeBackupFailure": true}`

		args := []string{
			ID,
			XIBMTenantID,
			Name,
			PolicyID,
			Environment,
			Priority,
			Description,
			StartTime,
			EndTimeUsecs,
			LastModifiedTimestampUsecs,
			AlertPolicy,
			Sla,
			QosPolicy,
			AbortInBlackouts,
			PauseInBlackouts,
			IsPaused,
			PausedNote,
			AdvancedConfigs,
			Db2Params,
			OracleParams,
			SapHanaParams,
			PhysicalParams,
			MssqlParams,
			KubernetesParams,
		}

		It("Puts together UpdateProtectionGroup options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewUpdateProtectionGroupCommandRunner(positiveFakeUtils, UpdateProtectionGroupMockSender{})
			command := backuprecoveryv1.GetUpdateProtectionGroupCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Reads JSON strings from a file when argument starts with @ symbol", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewUpdateProtectionGroupCommandRunner(positiveFakeUtils, UpdateProtectionGroupMockSender{})
			command := backuprecoveryv1.GetUpdateProtectionGroupCommand(runner)

			// Set up files for all arguments that support reading a JSON string from a file.
			defer GinkgoRecover()
			StartTimeContents := []byte(`{"hour": 0, "minute": 0, "timeZone": "America/Los_Angeles"}`)
			StartTimeFileErr := os.WriteFile("tempdir/start-time.json", StartTimeContents, 0644)
			if StartTimeFileErr != nil {
				Fail(StartTimeFileErr.Error())
			}
			AlertPolicyContents := []byte(`{"backupRunStatus": ["kSuccess","kFailure","kSlaViolation","kWarning"], "alertTargets": [{"emailAddress": "alert1@domain.com", "language": "en-us", "recipientType": "kTo"}], "raiseObjectLevelFailureAlert": true, "raiseObjectLevelFailureAlertAfterLastAttempt": true, "raiseObjectLevelFailureAlertAfterEachAttempt": true}`)
			AlertPolicyFileErr := os.WriteFile("tempdir/alert-policy.json", AlertPolicyContents, 0644)
			if AlertPolicyFileErr != nil {
				Fail(AlertPolicyFileErr.Error())
			}
			SlaContents := []byte(`[{"backupRunType": "kIncremental", "slaMinutes": 1}]`)
			SlaFileErr := os.WriteFile("tempdir/sla.json", SlaContents, 0644)
			if SlaFileErr != nil {
				Fail(SlaFileErr.Error())
			}
			AdvancedConfigsContents := []byte(`[{"key": "configKey", "value": "configValue"}]`)
			AdvancedConfigsFileErr := os.WriteFile("tempdir/advanced-configs.json", AdvancedConfigsContents, 0644)
			if AdvancedConfigsFileErr != nil {
				Fail(AdvancedConfigsFileErr.Error())
			}
			Db2ParamsContents := []byte(`{"backupJobArguments": [{"key": "configKey", "value": "configValue"}], "concurrency": 8, "excludeObjectIds": [26,27], "mounts": 1, "objects": [{"id": 26, "name": "testString"}], "sourceId": 26}`)
			Db2ParamsFileErr := os.WriteFile("tempdir/db2-params.json", Db2ParamsContents, 0644)
			if Db2ParamsFileErr != nil {
				Fail(Db2ParamsFileErr.Error())
			}
			OracleParamsContents := []byte(`{"fullAutoKillTimeoutSecs": 26, "incrAutoKillTimeoutSecs": 26, "logAutoKillTimeoutSecs": 26, "nfsProtocol": "kNoProtocol", "objects": [{"dbParams": [{"databaseId": 26, "dbChannels": [{"archiveLogRetentionDays": 38, "archiveLogRetentionHours": 38, "credentials": {"username": "testString", "password": "testString"}, "databaseNodeList": [{"channelCount": 38, "hostId": "testString", "port": 26, "sbtHostParams": {"sbtLibraryPath": "testString", "viewFsPath": "testString", "vipList": ["testString","anotherTestString"], "vlanInfoList": [{"gateway": "testString", "id": 38, "ipList": ["testString","anotherTestString"], "subnetIp": "testString"}]}}], "databaseUniqueName": "testString", "databaseUuid": "testString", "defaultChannelCount": 38, "dgRoleBasedBackup": {"allowBackupArchivelogOnAnyRole": false, "backupOnDgRole": "kPrimary"}, "enableDgPrimaryBackup": true, "maxHostCount": 38, "rmanBackupType": "kImageCopy"}]}], "sourceId": 26}], "persistMountpoints": true, "prePostScript": {"preScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true, "continueOnError": true}, "postScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true}}, "vlanParams": {"disableVlan": true, "interfaceName": "testString", "vlanId": 38}}`)
			OracleParamsFileErr := os.WriteFile("tempdir/oracle-params.json", OracleParamsContents, 0644)
			if OracleParamsFileErr != nil {
				Fail(OracleParamsFileErr.Error())
			}
			SapHanaParamsContents := []byte(`{"concurrency": 8, "delta": "testString", "excludeObjectIds": [26,27], "objects": [{"id": 26, "name": "testString"}], "sourceId": 26}`)
			SapHanaParamsFileErr := os.WriteFile("tempdir/sap-hana-params.json", SapHanaParamsContents, 0644)
			if SapHanaParamsFileErr != nil {
				Fail(SapHanaParamsFileErr.Error())
			}
			PhysicalParamsContents := []byte(`{"protectionType": "kFile", "volumeProtectionTypeParams": {"objects": [{"id": 3, "volumeGuids": ["volumeGuid1"], "enableSystemBackup": true, "excludedVssWriters": ["writerName1","writerName2"]}], "indexingPolicy": {"enableIndexing": true, "includePaths": ["~/dir1"], "excludePaths": ["~/dir2"]}, "performSourceSideDeduplication": true, "quiesce": true, "continueOnQuiesceFailure": true, "incrementalBackupAfterRestart": true, "prePostScript": {"preScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true, "continueOnError": true}, "postScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true}}, "dedupExclusionSourceIds": [26,27], "excludedVssWriters": ["writerName1","writerName2"], "cobmrBackup": true}, "fileProtectionTypeParams": {"excludedVssWriters": ["writerName1","writerName2"], "objects": [{"excludedVssWriters": ["writerName1","writerName2"], "id": 2, "filePaths": [{"includedPath": "~/dir1/", "excludedPaths": ["~/dir2"], "skipNestedVolumes": true}], "usesPathLevelSkipNestedVolumeSetting": true, "nestedVolumeTypesToSkip": ["volume1"], "followNasSymlinkTarget": true, "metadataFilePath": "~/dir3"}], "indexingPolicy": {"enableIndexing": true, "includePaths": ["~/dir1"], "excludePaths": ["~/dir2"]}, "performSourceSideDeduplication": true, "performBrickBasedDeduplication": true, "taskTimeouts": [{"timeoutMins": 26, "backupType": "kRegular"}], "quiesce": true, "continueOnQuiesceFailure": true, "cobmrBackup": true, "prePostScript": {"preScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true, "continueOnError": true}, "postScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true}}, "dedupExclusionSourceIds": [26,27], "globalExcludePaths": ["~/dir1"], "globalExcludeFS": ["~/dir2"], "ignorableErrors": ["kEOF","kNonExistent"], "allowParallelRuns": true}}`)
			PhysicalParamsFileErr := os.WriteFile("tempdir/physical-params.json", PhysicalParamsContents, 0644)
			if PhysicalParamsFileErr != nil {
				Fail(PhysicalParamsFileErr.Error())
			}
			MssqlParamsContents := []byte(`{"fileProtectionTypeParams": {"aagBackupPreferenceType": "kPrimaryReplicaOnly", "advancedSettings": {"clonedDbBackupStatus": "kError", "dbBackupIfNotOnlineStatus": "kError", "missingDbBackupStatus": "kError", "offlineRestoringDbBackupStatus": "kError", "readOnlyDbBackupStatus": "kError", "reportAllNonAutoprotectDbErrors": "kError"}, "backupSystemDbs": true, "excludeFilters": [{"filterString": "filterString", "isRegularExpression": false}], "fullBackupsCopyOnly": true, "logBackupNumStreams": 38, "logBackupWithClause": "backupWithClause", "prePostScript": {"preScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true, "continueOnError": true}, "postScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true}}, "useAagPreferencesFromServer": true, "userDbBackupPreferenceType": "kBackupAllDatabases", "additionalHostParams": [{"disableSourceSideDeduplication": true, "hostId": 26}], "objects": [{"id": 6}], "performSourceSideDeduplication": true}, "nativeProtectionTypeParams": {"aagBackupPreferenceType": "kPrimaryReplicaOnly", "advancedSettings": {"clonedDbBackupStatus": "kError", "dbBackupIfNotOnlineStatus": "kError", "missingDbBackupStatus": "kError", "offlineRestoringDbBackupStatus": "kError", "readOnlyDbBackupStatus": "kError", "reportAllNonAutoprotectDbErrors": "kError"}, "backupSystemDbs": true, "excludeFilters": [{"filterString": "filterString", "isRegularExpression": false}], "fullBackupsCopyOnly": true, "logBackupNumStreams": 38, "logBackupWithClause": "backupWithClause", "prePostScript": {"preScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true, "continueOnError": true}, "postScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true}}, "useAagPreferencesFromServer": true, "userDbBackupPreferenceType": "kBackupAllDatabases", "numStreams": 38, "objects": [{"id": 6}], "withClause": "withClause"}, "protectionType": "kFile", "volumeProtectionTypeParams": {"aagBackupPreferenceType": "kPrimaryReplicaOnly", "advancedSettings": {"clonedDbBackupStatus": "kError", "dbBackupIfNotOnlineStatus": "kError", "missingDbBackupStatus": "kError", "offlineRestoringDbBackupStatus": "kError", "readOnlyDbBackupStatus": "kError", "reportAllNonAutoprotectDbErrors": "kError"}, "backupSystemDbs": true, "excludeFilters": [{"filterString": "filterString", "isRegularExpression": false}], "fullBackupsCopyOnly": true, "logBackupNumStreams": 38, "logBackupWithClause": "backupWithClause", "prePostScript": {"preScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true, "continueOnError": true}, "postScript": {"path": "testString", "params": "testString", "timeoutSecs": 1, "isActive": true}}, "useAagPreferencesFromServer": true, "userDbBackupPreferenceType": "kBackupAllDatabases", "additionalHostParams": [{"enableSystemBackup": true, "hostId": 8, "volumeGuids": ["volumeGuid1"]}], "backupDbVolumesOnly": true, "incrementalBackupAfterRestart": true, "indexingPolicy": {"enableIndexing": true, "includePaths": ["~/dir1"], "excludePaths": ["~/dir2"]}, "objects": [{"id": 6}]}}`)
			MssqlParamsFileErr := os.WriteFile("tempdir/mssql-params.json", MssqlParamsContents, 0644)
			if MssqlParamsFileErr != nil {
				Fail(MssqlParamsFileErr.Error())
			}
			KubernetesParamsContents := []byte(`{"clusterScopedResourceInclusionPolicy": "kIncludeAll", "enableIndexing": true, "excludeLabelIds": [26,27,26,27],[26,27, 26,27], "excludeObjectIds": [26,27], "excludeParams": {"labelCombinationMethod": "AND", "labelFilterEntityType": "kPersistentVolumeClaim", "labelVector": [{}], "objects": [26,27], "selectedResources": [{"apiGroup": "testString", "isClusterScoped": true, "kind": "testString", "name": "testString", "resourceList": [{"entityId": 26, "name": "testString"}], "version": "testString"}]}, "includeParams": {"labelCombinationMethod": "AND", "labelFilterEntityType": "kPersistentVolumeClaim", "labelVector": [{}], "objects": [26,27], "selectedResources": [{"apiGroup": "testString", "isClusterScoped": true, "kind": "testString", "name": "testString", "resourceList": [{"entityId": 26, "name": "testString"}], "version": "testString"}]}, "labelIds": [26,27,26,27],[26,27, 26,27], "leverageCSISnapshot": true, "nonSnapshotBackup": true, "objects": [{"backupOnlyPvc": true, "excludeParams": {"labelCombinationMethod": "AND", "labelFilterEntityType": "kPersistentVolumeClaim", "labelVector": [{}], "objects": [26,27], "selectedResources": [{"apiGroup": "testString", "isClusterScoped": true, "kind": "testString", "name": "testString", "resourceList": [{"entityId": 26, "name": "testString"}], "version": "testString"}]}, "excludePvcs": [{}], "excludedResources": ["testString","anotherTestString"], "failBackupOnHookFailure": true, "id": 26, "includeParams": {"labelCombinationMethod": "AND", "labelFilterEntityType": "kPersistentVolumeClaim", "labelVector": [{}], "objects": [26,27], "selectedResources": [{"apiGroup": "testString", "isClusterScoped": true, "kind": "testString", "name": "testString", "resourceList": [{"entityId": 26, "name": "testString"}], "version": "testString"}]}, "includePvcs": [{}], "includedResources": ["testString","anotherTestString"], "quiesceGroups": [{"quiesceMode": "kQuiesceTogether", "quiesceRules": [{"podSelectorLabels": [{}], "postSnapshotHooks": [{"commands": ["testString","anotherTestString"], "container": "testString", "failOnError": true, "timeout": 26}], "preSnapshotHooks": [{"commands": ["testString","anotherTestString"], "container": "testString", "failOnError": true, "timeout": 26}]}]}]}], "snapshotTimeoutSeconds": 38, "vlanParams": {"disableVlan": true, "interfaceName": "testString", "vlanId": 38}, "volumeBackupFailure": true}`)
			KubernetesParamsFileErr := os.WriteFile("tempdir/kubernetes-params.json", KubernetesParamsContents, 0644)
			if KubernetesParamsFileErr != nil {
				Fail(KubernetesParamsFileErr.Error())
			}

			ID := `--id=testString`
			XIBMTenantID := `--xibm-tenant-id=tenantId`
			Name := `--name=update-protection-group`
			PolicyID := `--policy-id=xxxxxxxxxxxxxxxx:xxxxxxxxxxxxx:xx`
			Environment := `--environment=kPhysical`
			Priority := `--priority=kLow`
			Description := `--description=Protection Group`
			StartTime := `--start-time=@tempdir/start-time.json`
			EndTimeUsecs := `--end-time-usecs=26`
			LastModifiedTimestampUsecs := `--last-modified-timestamp-usecs=26`
			AlertPolicy := `--alert-policy=@tempdir/alert-policy.json`
			Sla := `--sla=@tempdir/sla.json`
			QosPolicy := `--qos-policy=kBackupHDD`
			AbortInBlackouts := `--abort-in-blackouts=true`
			PauseInBlackouts := `--pause-in-blackouts=true`
			IsPaused := `--is-paused=true`
			PausedNote := `--paused-note=testString`
			AdvancedConfigs := `--advanced-configs=@tempdir/advanced-configs.json`
			Db2Params := `--db2-params=@tempdir/db2-params.json`
			OracleParams := `--oracle-params=@tempdir/oracle-params.json`
			SapHanaParams := `--sap-hana-params=@tempdir/sap-hana-params.json`
			PhysicalParams := `--physical-params=@tempdir/physical-params.json`
			MssqlParams := `--mssql-params=@tempdir/mssql-params.json`
			KubernetesParams := `--kubernetes-params=@tempdir/kubernetes-params.json`

			argsWithFiles := []string{
				ID,
				XIBMTenantID,
				Name,
				PolicyID,
				Environment,
				Priority,
				Description,
				StartTime,
				EndTimeUsecs,
				LastModifiedTimestampUsecs,
				AlertPolicy,
				Sla,
				QosPolicy,
				AbortInBlackouts,
				PauseInBlackouts,
				IsPaused,
				PausedNote,
				AdvancedConfigs,
				Db2Params,
				OracleParams,
				SapHanaParams,
				PhysicalParams,
				MssqlParams,
				KubernetesParams,
			}
			command.SetArgs(argsWithFiles)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for UpdateProtectionGroup", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewUpdateProtectionGroupCommandRunner(negativeFakeUtils, UpdateProtectionGroupErrorSender{})
			command := backuprecoveryv1.GetUpdateProtectionGroupCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("DeleteProtectionGroup", func() {
		// put together mock arguments
		ID := `--id=testString`
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		DeleteSnapshots := `--delete-snapshots=true`

		args := []string{
			ID,
			XIBMTenantID,
			DeleteSnapshots,
		}

		It("Puts together DeleteProtectionGroup options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewDeleteProtectionGroupCommandRunner(positiveFakeUtils, DeleteProtectionGroupMockSender{})
			command := backuprecoveryv1.GetDeleteProtectionGroupCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for DeleteProtectionGroup", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewDeleteProtectionGroupCommandRunner(negativeFakeUtils, DeleteProtectionGroupErrorSender{})
			command := backuprecoveryv1.GetDeleteProtectionGroupCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("GetProtectionGroupRuns", func() {
		// put together mock arguments
		ID := `--id=testString`
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		RequestInitiatorType := `--request-initiator-type=UIUser`
		RunID := `--run-id=11:111`
		StartTimeUsecs := `--start-time-usecs=26`
		EndTimeUsecs := `--end-time-usecs=26`
		RunTypes := `--run-types=kAll,kHydrateCDP,kSystem,kStorageArraySnapshot,kIncremental,kFull,kLog`
		IncludeObjectDetails := `--include-object-details=true`
		LocalBackupRunStatus := `--local-backup-run-status=Accepted,Running,Canceled,Canceling,Failed,Missed,Succeeded,SucceededWithWarning,OnHold,Finalizing,Skipped,Paused`
		ReplicationRunStatus := `--replication-run-status=Accepted,Running,Canceled,Canceling,Failed,Missed,Succeeded,SucceededWithWarning,OnHold,Finalizing,Skipped,Paused`
		ArchivalRunStatus := `--archival-run-status=Accepted,Running,Canceled,Canceling,Failed,Missed,Succeeded,SucceededWithWarning,OnHold,Finalizing,Skipped,Paused`
		CloudSpinRunStatus := `--cloud-spin-run-status=Accepted,Running,Canceled,Canceling,Failed,Missed,Succeeded,SucceededWithWarning,OnHold,Finalizing,Skipped,Paused`
		NumRuns := `--num-runs=26`
		ExcludeNonRestorableRuns := `--exclude-non-restorable-runs=false`
		RunTags := `--run-tags=tag1`
		UseCachedData := `--use-cached-data=true`
		FilterByEndTime := `--filter-by-end-time=true`
		SnapshotTargetTypes := `--snapshot-target-types=Local,Archival,RpaasArchival,StorageArraySnapshot,Remote`
		OnlyReturnSuccessfulCopyRun := `--only-return-successful-copy-run=true`
		FilterByCopyTaskEndTime := `--filter-by-copy-task-end-time=true`

		args := []string{
			ID,
			XIBMTenantID,
			RequestInitiatorType,
			RunID,
			StartTimeUsecs,
			EndTimeUsecs,
			RunTypes,
			IncludeObjectDetails,
			LocalBackupRunStatus,
			ReplicationRunStatus,
			ArchivalRunStatus,
			CloudSpinRunStatus,
			NumRuns,
			ExcludeNonRestorableRuns,
			RunTags,
			UseCachedData,
			FilterByEndTime,
			SnapshotTargetTypes,
			OnlyReturnSuccessfulCopyRun,
			FilterByCopyTaskEndTime,
		}

		It("Puts together GetProtectionGroupRuns options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetProtectionGroupRunsCommandRunner(positiveFakeUtils, GetProtectionGroupRunsMockSender{})
			command := backuprecoveryv1.GetGetProtectionGroupRunsCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for GetProtectionGroupRuns", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetProtectionGroupRunsCommandRunner(negativeFakeUtils, GetProtectionGroupRunsErrorSender{})
			command := backuprecoveryv1.GetGetProtectionGroupRunsCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("UpdateProtectionGroupRun", func() {
		// put together mock arguments
		ID := `--id=testString`
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		UpdateProtectionGroupRunParams := `--update-protection-group-run-params=[{"runId": "11:111", "localSnapshotConfig": {"enableLegalHold": true, "deleteSnapshot": true, "dataLock": "Compliance", "daysToKeep": 26}, "replicationSnapshotConfig": {"newSnapshotConfig": [{"id": 26, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}}], "updateExistingSnapshotConfig": [{"id": 4, "name": "update-snapshot-config", "enableLegalHold": true, "deleteSnapshot": true, "resync": true, "dataLock": "Compliance", "daysToKeep": 26}]}, "archivalSnapshotConfig": {"newSnapshotConfig": [{"id": 2, "archivalTargetType": "Tape", "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnlyFullySuccessful": true}], "updateExistingSnapshotConfig": [{"id": 3, "name": "update-snapshot-config", "archivalTargetType": "Tape", "enableLegalHold": true, "deleteSnapshot": true, "resync": true, "dataLock": "Compliance", "daysToKeep": 26}]}}]`

		args := []string{
			ID,
			XIBMTenantID,
			UpdateProtectionGroupRunParams,
		}

		It("Puts together UpdateProtectionGroupRun options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewUpdateProtectionGroupRunCommandRunner(positiveFakeUtils, UpdateProtectionGroupRunMockSender{})
			command := backuprecoveryv1.GetUpdateProtectionGroupRunCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Reads JSON strings from a file when argument starts with @ symbol", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewUpdateProtectionGroupRunCommandRunner(positiveFakeUtils, UpdateProtectionGroupRunMockSender{})
			command := backuprecoveryv1.GetUpdateProtectionGroupRunCommand(runner)

			// Set up files for all arguments that support reading a JSON string from a file.
			defer GinkgoRecover()
			UpdateProtectionGroupRunParamsContents := []byte(`[{"runId": "11:111", "localSnapshotConfig": {"enableLegalHold": true, "deleteSnapshot": true, "dataLock": "Compliance", "daysToKeep": 26}, "replicationSnapshotConfig": {"newSnapshotConfig": [{"id": 26, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}}], "updateExistingSnapshotConfig": [{"id": 4, "name": "update-snapshot-config", "enableLegalHold": true, "deleteSnapshot": true, "resync": true, "dataLock": "Compliance", "daysToKeep": 26}]}, "archivalSnapshotConfig": {"newSnapshotConfig": [{"id": 2, "archivalTargetType": "Tape", "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnlyFullySuccessful": true}], "updateExistingSnapshotConfig": [{"id": 3, "name": "update-snapshot-config", "archivalTargetType": "Tape", "enableLegalHold": true, "deleteSnapshot": true, "resync": true, "dataLock": "Compliance", "daysToKeep": 26}]}}]`)
			UpdateProtectionGroupRunParamsFileErr := os.WriteFile("tempdir/update-protection-group-run-params.json", UpdateProtectionGroupRunParamsContents, 0644)
			if UpdateProtectionGroupRunParamsFileErr != nil {
				Fail(UpdateProtectionGroupRunParamsFileErr.Error())
			}

			ID := `--id=testString`
			XIBMTenantID := `--xibm-tenant-id=tenantId`
			UpdateProtectionGroupRunParams := `--update-protection-group-run-params=@tempdir/update-protection-group-run-params.json`

			argsWithFiles := []string{
				ID,
				XIBMTenantID,
				UpdateProtectionGroupRunParams,
			}
			command.SetArgs(argsWithFiles)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for UpdateProtectionGroupRun", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewUpdateProtectionGroupRunCommandRunner(negativeFakeUtils, UpdateProtectionGroupRunErrorSender{})
			command := backuprecoveryv1.GetUpdateProtectionGroupRunCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("CreateProtectionGroupRun", func() {
		// put together mock arguments
		ID := `--id=runId`
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		RunType := `--run-type=kRegular`
		Objects := `--objects=[{"id": 4, "appIds": [26,27], "physicalParams": {"metadataFilePath": "~/metadata"}}]`
		TargetsConfig := `--targets-config={"usePolicyDefaults": false, "replications": [{"id": 26, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}}], "archivals": [{"id": 26, "archivalTargetType": "Tape", "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnlyFullySuccessful": true}], "cloudReplications": [{"awsTarget": {"region": 26, "sourceId": 26}, "azureTarget": {"resourceGroup": 26, "sourceId": 26}, "targetType": "AWS", "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}}]}`

		args := []string{
			ID,
			XIBMTenantID,
			RunType,
			Objects,
			TargetsConfig,
		}

		It("Puts together CreateProtectionGroupRun options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewCreateProtectionGroupRunCommandRunner(positiveFakeUtils, CreateProtectionGroupRunMockSender{})
			command := backuprecoveryv1.GetCreateProtectionGroupRunCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Reads JSON strings from a file when argument starts with @ symbol", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewCreateProtectionGroupRunCommandRunner(positiveFakeUtils, CreateProtectionGroupRunMockSender{})
			command := backuprecoveryv1.GetCreateProtectionGroupRunCommand(runner)

			// Set up files for all arguments that support reading a JSON string from a file.
			defer GinkgoRecover()
			ObjectsContents := []byte(`[{"id": 4, "appIds": [26,27], "physicalParams": {"metadataFilePath": "~/metadata"}}]`)
			ObjectsFileErr := os.WriteFile("tempdir/objects.json", ObjectsContents, 0644)
			if ObjectsFileErr != nil {
				Fail(ObjectsFileErr.Error())
			}
			TargetsConfigContents := []byte(`{"usePolicyDefaults": false, "replications": [{"id": 26, "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}}], "archivals": [{"id": 26, "archivalTargetType": "Tape", "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}, "copyOnlyFullySuccessful": true}], "cloudReplications": [{"awsTarget": {"region": 26, "sourceId": 26}, "azureTarget": {"resourceGroup": 26, "sourceId": 26}, "targetType": "AWS", "retention": {"unit": "Days", "duration": 1, "dataLockConfig": {"mode": "Compliance", "unit": "Days", "duration": 1, "enableWormOnExternalTarget": true}}}]}`)
			TargetsConfigFileErr := os.WriteFile("tempdir/targets-config.json", TargetsConfigContents, 0644)
			if TargetsConfigFileErr != nil {
				Fail(TargetsConfigFileErr.Error())
			}

			ID := `--id=runId`
			XIBMTenantID := `--xibm-tenant-id=tenantId`
			RunType := `--run-type=kRegular`
			Objects := `--objects=@tempdir/objects.json`
			TargetsConfig := `--targets-config=@tempdir/targets-config.json`

			argsWithFiles := []string{
				ID,
				XIBMTenantID,
				RunType,
				Objects,
				TargetsConfig,
			}
			command.SetArgs(argsWithFiles)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for CreateProtectionGroupRun", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewCreateProtectionGroupRunCommandRunner(negativeFakeUtils, CreateProtectionGroupRunErrorSender{})
			command := backuprecoveryv1.GetCreateProtectionGroupRunCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("GetProtectionGroupRun", func() {
		// put together mock arguments
		ID := `--id=testString`
		RunID := `--run-id=testString`
		RequestInitiatorType := `--request-initiator-type=UIUser`
		TenantIds := `--tenant-ids=testString,anotherTestString`
		IncludeTenants := `--include-tenants=true`
		IncludeObjectDetails := `--include-object-details=true`
		UseCachedData := `--use-cached-data=true`

		args := []string{
			ID,
			RunID,
			RequestInitiatorType,
			TenantIds,
			IncludeTenants,
			IncludeObjectDetails,
			UseCachedData,
		}

		It("Puts together GetProtectionGroupRun options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetProtectionGroupRunCommandRunner(positiveFakeUtils, GetProtectionGroupRunMockSender{})
			command := backuprecoveryv1.GetGetProtectionGroupRunCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for GetProtectionGroupRun", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetProtectionGroupRunCommandRunner(negativeFakeUtils, GetProtectionGroupRunErrorSender{})
			command := backuprecoveryv1.GetGetProtectionGroupRunCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("PerformActionOnProtectionGroupRun", func() {
		// put together mock arguments
		ID := `--id=runId`
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		Action := `--action=Pause`
		PauseParams := `--pause-params=[{"runId": "11:111"}]`
		ResumeParams := `--resume-params=[{"runId": "11:111"}]`
		CancelParams := `--cancel-params=[{"runId": "11:111", "localTaskId": "123:456:789", "objectIds": [26,27], "replicationTaskId": ["123:456:789"], "archivalTaskId": ["123:456:789"], "cloudSpinTaskId": ["123:456:789"]}]`

		args := []string{
			ID,
			XIBMTenantID,
			Action,
			PauseParams,
			ResumeParams,
			CancelParams,
		}

		It("Puts together PerformActionOnProtectionGroupRun options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewPerformActionOnProtectionGroupRunCommandRunner(positiveFakeUtils, PerformActionOnProtectionGroupRunMockSender{})
			command := backuprecoveryv1.GetPerformActionOnProtectionGroupRunCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Reads JSON strings from a file when argument starts with @ symbol", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewPerformActionOnProtectionGroupRunCommandRunner(positiveFakeUtils, PerformActionOnProtectionGroupRunMockSender{})
			command := backuprecoveryv1.GetPerformActionOnProtectionGroupRunCommand(runner)

			// Set up files for all arguments that support reading a JSON string from a file.
			defer GinkgoRecover()
			PauseParamsContents := []byte(`[{"runId": "11:111"}]`)
			PauseParamsFileErr := os.WriteFile("tempdir/pause-params.json", PauseParamsContents, 0644)
			if PauseParamsFileErr != nil {
				Fail(PauseParamsFileErr.Error())
			}
			ResumeParamsContents := []byte(`[{"runId": "11:111"}]`)
			ResumeParamsFileErr := os.WriteFile("tempdir/resume-params.json", ResumeParamsContents, 0644)
			if ResumeParamsFileErr != nil {
				Fail(ResumeParamsFileErr.Error())
			}
			CancelParamsContents := []byte(`[{"runId": "11:111", "localTaskId": "123:456:789", "objectIds": [26,27], "replicationTaskId": ["123:456:789"], "archivalTaskId": ["123:456:789"], "cloudSpinTaskId": ["123:456:789"]}]`)
			CancelParamsFileErr := os.WriteFile("tempdir/cancel-params.json", CancelParamsContents, 0644)
			if CancelParamsFileErr != nil {
				Fail(CancelParamsFileErr.Error())
			}

			ID := `--id=runId`
			XIBMTenantID := `--xibm-tenant-id=tenantId`
			Action := `--action=Pause`
			PauseParams := `--pause-params=@tempdir/pause-params.json`
			ResumeParams := `--resume-params=@tempdir/resume-params.json`
			CancelParams := `--cancel-params=@tempdir/cancel-params.json`

			argsWithFiles := []string{
				ID,
				XIBMTenantID,
				Action,
				PauseParams,
				ResumeParams,
				CancelParams,
			}
			command.SetArgs(argsWithFiles)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for PerformActionOnProtectionGroupRun", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewPerformActionOnProtectionGroupRunCommandRunner(negativeFakeUtils, PerformActionOnProtectionGroupRunErrorSender{})
			command := backuprecoveryv1.GetPerformActionOnProtectionGroupRunCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("GetProtectionRunProgress", func() {
		// put together mock arguments
		RunID := `--run-id=testString`
		Objects := `--objects=26,27`
		TenantIds := `--tenant-ids=testString,anotherTestString`
		IncludeTenants := `--include-tenants=true`
		IncludeFinishedTasks := `--include-finished-tasks=true`
		StartTimeUsecs := `--start-time-usecs=26`
		EndTimeUsecs := `--end-time-usecs=26`
		MaxTasksNum := `--max-tasks-num=38`
		ExcludeObjectDetails := `--exclude-object-details=true`
		IncludeEventLogs := `--include-event-logs=true`
		MaxLogLevel := `--max-log-level=38`
		RunTaskPath := `--run-task-path=testString`
		ObjectTaskPaths := `--object-task-paths=testString,anotherTestString`

		args := []string{
			RunID,
			Objects,
			TenantIds,
			IncludeTenants,
			IncludeFinishedTasks,
			StartTimeUsecs,
			EndTimeUsecs,
			MaxTasksNum,
			ExcludeObjectDetails,
			IncludeEventLogs,
			MaxLogLevel,
			RunTaskPath,
			ObjectTaskPaths,
		}

		It("Puts together GetProtectionRunProgress options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetProtectionRunProgressCommandRunner(positiveFakeUtils, GetProtectionRunProgressMockSender{})
			command := backuprecoveryv1.GetGetProtectionRunProgressCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for GetProtectionRunProgress", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetProtectionRunProgressCommandRunner(negativeFakeUtils, GetProtectionRunProgressErrorSender{})
			command := backuprecoveryv1.GetGetProtectionRunProgressCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("GetRecoveries", func() {
		// put together mock arguments
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		Ids := `--ids=11:111:11`
		ReturnOnlyChildRecoveries := `--return-only-child-recoveries=true`
		StartTimeUsecs := `--start-time-usecs=26`
		EndTimeUsecs := `--end-time-usecs=26`
		SnapshotTargetType := `--snapshot-target-type=Local,Archival,RpaasArchival,StorageArraySnapshot,Remote`
		ArchivalTargetType := `--archival-target-type=Tape,Cloud,Nas`
		SnapshotEnvironments := `--snapshot-environments=kPhysical,kSQL,kKubernetes,kOracle,kSAPHANA,kDB2`
		Status := `--status=Accepted,Running,Canceled,Canceling,Failed,Missed,Succeeded,SucceededWithWarning,OnHold,Finalizing,Skipped,LegalHold`
		RecoveryActions := `--recovery-actions=RecoverVMs,RecoverFiles,InstantVolumeMount,RecoverVmDisks,RecoverVApps,RecoverVAppTemplates,UptierSnapshot,RecoverRDS,RecoverAurora,RecoverS3Buckets,RecoverRDSPostgres,RecoverAzureSQL,RecoverApps,CloneApps,RecoverNasVolume,RecoverPhysicalVolumes,RecoverSystem,RecoverExchangeDbs,CloneAppView,RecoverSanVolumes,RecoverSanGroup,RecoverMailbox,RecoverOneDrive,RecoverSharePoint,RecoverPublicFolders,RecoverMsGroup,RecoverMsTeam,ConvertToPst,DownloadChats,RecoverMailboxCSM,RecoverOneDriveCSM,RecoverSharePointCSM,RecoverNamespaces,RecoverObjects,RecoverSfdcObjects,RecoverSfdcOrg,RecoverSfdcRecords,DownloadFilesAndFolders,CloneVMs,CloneView,CloneRefreshApp,CloneVMsToView,ConvertAndDeployVMs,DeployVMs`

		args := []string{
			XIBMTenantID,
			Ids,
			ReturnOnlyChildRecoveries,
			StartTimeUsecs,
			EndTimeUsecs,
			SnapshotTargetType,
			ArchivalTargetType,
			SnapshotEnvironments,
			Status,
			RecoveryActions,
		}

		It("Puts together GetRecoveries options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetRecoveriesCommandRunner(positiveFakeUtils, GetRecoveriesMockSender{})
			command := backuprecoveryv1.GetGetRecoveriesCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for GetRecoveries", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetRecoveriesCommandRunner(negativeFakeUtils, GetRecoveriesErrorSender{})
			command := backuprecoveryv1.GetGetRecoveriesCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("CreateRecovery", func() {
		// put together mock arguments
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		Name := `--name=create-recovery`
		SnapshotEnvironment := `--snapshot-environment=kPhysical`
		Db2Params := `--db2-params={"recoverDB2Params": {"concurrency": 1, "mounts": 1, "recoverToNewSource": true, "recoveryJobArguments": [{"key": "testString", "value": "testString"}], "recoveryTargetConfig": {"source": {"id": 26}}, "rollforwardDatabase": true, "snapshots": [{"snapshotId": "testString", "pointInTimeUsecs": 26, "protectionGroupId": "testString", "protectionGroupName": "testString", "recoverFromStandby": true, "objects": [{"objectId": 26, "objectName": "testString", "overwrite": true, "renameTo": "testString"}]}]}, "recoveryAction": "RecoverObjects"}`
		OracleParams := `--oracle-params={"objects": [{"snapshotId": "testString", "pointInTimeUsecs": 26, "protectionGroupId": "testString", "protectionGroupName": "testString", "recoverFromStandby": true}], "recoverAppParams": {"oracleTargetParams": {"newSourceConfig": {"host": {"id": 26}, "recoverDatabaseParams": {"dbChannels": [{"archiveLogRetentionDays": 38, "archiveLogRetentionHours": 38, "credentials": {"username": "testString", "password": "testString"}, "databaseNodeList": [{"channelCount": 38, "hostId": "testString", "port": 26, "sbtHostParams": {"sbtLibraryPath": "testString", "viewFsPath": "testString", "vipList": ["testString","anotherTestString"], "vlanInfoList": [{"gateway": "testString", "id": 38, "ipList": ["testString","anotherTestString"], "subnetIp": "testString"}]}}], "databaseUniqueName": "testString", "databaseUuid": "testString", "defaultChannelCount": 38, "dgRoleBasedBackup": {"allowBackupArchivelogOnAnyRole": false, "backupOnDgRole": "kPrimary"}, "enableDgPrimaryBackup": true, "maxHostCount": 38, "rmanBackupType": "kImageCopy"}], "granularRestoreInfo": {"granularityType": "kPDB", "pdbRestoreParams": {"dropDuplicatePDB": true, "includeInRestore": true, "pdbObjects": [{"dbId": "testString", "dbName": "testString"}], "renamePdbMap": [{"key": "testString", "value": "testString"}], "restoreToExistingCdb": true, "sourceCdbKeystorePassword": "testString", "targetCdbKeystorePassword": "testString"}}, "nfsProtocol": "kNoProtocol", "oracleArchiveLogInfo": {"archiveLogRestoreDest": "testString", "rangeInfoVec": [{"endOfRange": 26, "incarnationId": 26, "protectionGroupId": "testString", "resetLogId": 26, "startOfRange": 26, "threadId": 26}], "rangeType": "Time"}, "oracleRecoveryValidationInfo": {"createDummyInstance": true}, "recoveryMode": true, "restoreSpfileOrPfileInfo": {"fileLocation": "testString", "shouldRestoreSpfileOrPfile": true}, "restoreTimeUsecs": 26, "shellEvironmentVars": [{"key": "testString", "value": "testString"}], "useScnForRestore": true}, "recoverViewParams": {"dbChannels": [{"archiveLogRetentionDays": 38, "archiveLogRetentionHours": 38, "credentials": {"username": "testString", "password": "testString"}, "databaseNodeList": [{"channelCount": 38, "hostId": "testString", "port": 26, "sbtHostParams": {"sbtLibraryPath": "testString", "viewFsPath": "testString", "vipList": ["testString","anotherTestString"], "vlanInfoList": [{"gateway": "testString", "id": 38, "ipList": ["testString","anotherTestString"], "subnetIp": "testString"}]}}], "databaseUniqueName": "testString", "databaseUuid": "testString", "defaultChannelCount": 38, "dgRoleBasedBackup": {"allowBackupArchivelogOnAnyRole": false, "backupOnDgRole": "kPrimary"}, "enableDgPrimaryBackup": true, "maxHostCount": 38, "rmanBackupType": "kImageCopy"}], "granularRestoreInfo": {"granularityType": "kPDB", "pdbRestoreParams": {"dropDuplicatePDB": true, "includeInRestore": true, "pdbObjects": [{"dbId": "testString", "dbName": "testString"}], "renamePdbMap": [{"key": "testString", "value": "testString"}], "restoreToExistingCdb": true, "sourceCdbKeystorePassword": "testString", "targetCdbKeystorePassword": "testString"}}, "nfsProtocol": "kNoProtocol", "oracleArchiveLogInfo": {"archiveLogRestoreDest": "testString", "rangeInfoVec": [{"endOfRange": 26, "incarnationId": 26, "protectionGroupId": "testString", "resetLogId": 26, "startOfRange": 26, "threadId": 26}], "rangeType": "Time"}, "oracleRecoveryValidationInfo": {"createDummyInstance": true}, "recoveryMode": true, "restoreSpfileOrPfileInfo": {"fileLocation": "testString", "shouldRestoreSpfileOrPfile": true}, "restoreTimeUsecs": 26, "shellEvironmentVars": [{"key": "testString", "value": "testString"}], "useScnForRestore": true}, "recoveryTarget": "RecoverDatabase"}, "originalSourceConfig": {"dbChannels": [{"archiveLogRetentionDays": 38, "archiveLogRetentionHours": 38, "credentials": {"username": "testString", "password": "testString"}, "databaseNodeList": [{"channelCount": 38, "hostId": "testString", "port": 26, "sbtHostParams": {"sbtLibraryPath": "testString", "viewFsPath": "testString", "vipList": ["testString","anotherTestString"], "vlanInfoList": [{"gateway": "testString", "id": 38, "ipList": ["testString","anotherTestString"], "subnetIp": "testString"}]}}], "databaseUniqueName": "testString", "databaseUuid": "testString", "defaultChannelCount": 38, "dgRoleBasedBackup": {"allowBackupArchivelogOnAnyRole": false, "backupOnDgRole": "kPrimary"}, "enableDgPrimaryBackup": true, "maxHostCount": 38, "rmanBackupType": "kImageCopy"}], "granularRestoreInfo": {"granularityType": "kPDB", "pdbRestoreParams": {"dropDuplicatePDB": true, "includeInRestore": true, "pdbObjects": [{"dbId": "testString", "dbName": "testString"}], "renamePdbMap": [{"key": "testString", "value": "testString"}], "restoreToExistingCdb": true, "sourceCdbKeystorePassword": "testString", "targetCdbKeystorePassword": "testString"}}, "nfsProtocol": "kNoProtocol", "oracleArchiveLogInfo": {"archiveLogRestoreDest": "testString", "rangeInfoVec": [{"endOfRange": 26, "incarnationId": 26, "protectionGroupId": "testString", "resetLogId": 26, "startOfRange": 26, "threadId": 26}], "rangeType": "Time"}, "oracleRecoveryValidationInfo": {"createDummyInstance": true}, "recoveryMode": true, "restoreSpfileOrPfileInfo": {"fileLocation": "testString", "shouldRestoreSpfileOrPfile": true}, "restoreTimeUsecs": 26, "shellEvironmentVars": [{"key": "testString", "value": "testString"}], "useScnForRestore": true}, "recoverToNewSource": true}, "targetEnvironment": "kOracle", "vlanConfig": {"id": 38, "disableVlan": true}}, "recoveryAction": "RecoverApps"}`
		SapHanaParams := `--sap-hana-params={"recoverSapHanaParams": {"concurrency": 1, "recoverTo": 26, "snapshots": [{"snapshotId": "testString", "pointInTimeUsecs": 26, "protectionGroupId": "testString", "protectionGroupName": "testString", "recoverFromStandby": true, "objects": [{"objectId": 26, "objectName": "testString", "overwrite": true, "renameTo": "testString"}]}], "startDatabase": true}, "recoveryAction": "RecoverObjects"}`
		PhysicalParams := `--physical-params={"objects": [{"snapshotId": "snapshotID", "pointInTimeUsecs": 26, "protectionGroupId": "protectionGroupID", "protectionGroupName": "protectionGroupName", "recoverFromStandby": true}], "recoveryAction": "RecoverPhysicalVolumes", "recoverVolumeParams": {"targetEnvironment": "kPhysical", "physicalTargetParams": {"mountTarget": {"id": 26}, "volumeMapping": [{"sourceVolumeGuid": "sourceVolumeGuid", "destinationVolumeGuid": "destinationVolumeGuid"}], "forceUnmountVolume": true, "vlanConfig": {"id": 38, "disableVlan": true}}}, "mountVolumeParams": {"targetEnvironment": "kPhysical", "physicalTargetParams": {"mountToOriginalTarget": true, "originalTargetConfig": {"serverCredentials": {"username": "Username", "password": "Password"}}, "newTargetConfig": {"mountTarget": {"id": 26}, "serverCredentials": {"username": "Username", "password": "Password"}}, "readOnlyMount": true, "volumeNames": ["volume1"], "vlanConfig": {"id": 38, "disableVlan": true}}}, "recoverFileAndFolderParams": {"filesAndFolders": [{"absolutePath": "~/folder1", "isDirectory": true, "isViewFileRecovery": true}], "targetEnvironment": "kPhysical", "physicalTargetParams": {"recoverTarget": {"id": 26}, "restoreToOriginalPaths": true, "overwriteExisting": true, "alternateRestoreDirectory": "~/dirAlt", "preserveAttributes": true, "preserveTimestamps": true, "preserveAcls": true, "continueOnError": true, "saveSuccessFiles": true, "vlanConfig": {"id": 38, "disableVlan": true}, "restoreEntityType": "kRegular"}}, "downloadFileAndFolderParams": {"expiryTimeUsecs": 26, "filesAndFolders": [{"absolutePath": "~/folder1", "isDirectory": true, "isViewFileRecovery": true}], "downloadFilePath": "~/downloadFile"}, "systemRecoveryParams": {"fullNasPath": "~/nas"}}`
		KubernetesParams := `--kubernetes-params={"downloadFileAndFolderParams": {"expiryTimeUsecs": 26, "filesAndFolders": [{"absolutePath": "~/folder1", "isDirectory": true, "isViewFileRecovery": true}], "downloadFilePath": "testString"}, "objects": [{"snapshotId": "snapshotID", "pointInTimeUsecs": 26, "protectionGroupId": "protectionGroupID", "protectionGroupName": "protectionGroupName", "recoverFromStandby": true}], "recoverFileAndFolderParams": {"filesAndFolders": [{"absolutePath": "~/folder1", "isDirectory": true, "isViewFileRecovery": true}], "kubernetesTargetParams": {"continueOnError": true, "newTargetConfig": {"absolutePath": "testString", "targetNamespace": {"id": 26}, "targetPvc": {"id": 26}, "targetSource": {"id": 26}}, "originalTargetConfig": {"alternatePath": "testString", "recoverToOriginalPath": true}, "overwriteExisting": true, "preserveAttributes": true, "recoverToOriginalTarget": true, "vlanConfig": {"id": 38, "disableVlan": true}}, "targetEnvironment": "kKubernetes"}, "recoverNamespaceParams": {"kubernetesTargetParams": {"excludeParams": {"labelCombinationMethod": "AND", "labelFilterEntityType": "kPersistentVolumeClaim", "labelVector": [{}], "objects": [26,27], "selectedResources": [{"apiGroup": "testString", "isClusterScoped": true, "kind": "testString", "name": "testString", "resourceList": [{"entityId": 26, "name": "testString"}], "version": "testString"}]}, "excludedPvcs": [{}], "includeParams": {"labelCombinationMethod": "AND", "labelFilterEntityType": "kPersistentVolumeClaim", "labelVector": [{}], "objects": [26,27], "selectedResources": [{"apiGroup": "testString", "isClusterScoped": true, "kind": "testString", "name": "testString", "resourceList": [{"entityId": 26, "name": "testString"}], "version": "testString"}]}, "objects": [{"snapshotId": "testString", "pointInTimeUsecs": 26, "protectionGroupId": "testString", "protectionGroupName": "testString", "recoverFromStandby": true, "excludeParams": {"labelCombinationMethod": "AND", "labelFilterEntityType": "kPersistentVolumeClaim", "labelVector": [{}], "objects": [26,27], "selectedResources": [{"apiGroup": "testString", "isClusterScoped": true, "kind": "testString", "name": "testString", "resourceList": [{"entityId": 26, "name": "testString"}], "version": "testString"}]}, "includeParams": {"labelCombinationMethod": "AND", "labelFilterEntityType": "kPersistentVolumeClaim", "labelVector": [{}], "objects": [26,27], "selectedResources": [{"apiGroup": "testString", "isClusterScoped": true, "kind": "testString", "name": "testString", "resourceList": [{"entityId": 26, "name": "testString"}], "version": "testString"}]}, "recoverPvcsOnly": true, "restoreHooks": [{"labelSelector": [{}], "name": "testString", "postHookErrorPolicy": "kFail", "postRecoveryHooks": [{"command": "testString", "commandTimeoutSecs": 38, "containerName": "testString", "waitForReady": true, "waitTimeoutSecs": 38}], "preRecoveryHookTimeoutSecs": 38, "preRecoveryHooks": [{"command": "testString", "containerImage": "testString", "containerName": "testString", "volumeMounts": [{"mountPath": "testString", "name": "testString"}]}]}], "storageClass": {"storageClassMapping": [{}], "useStorageClassMapping": true}, "unbindPvcs": true}], "recoverClusterScopedResources": {"excludedClusterScopedResources": {"labelCombinationMethod": "AND", "labelFilterEntityType": "kPersistentVolumeClaim", "labelVector": [{}], "objects": [26,27], "selectedResources": [{"apiGroup": "testString", "isClusterScoped": true, "kind": "testString", "name": "testString", "resourceList": [{"entityId": 26, "name": "testString"}], "version": "testString"}]}, "includedClusterScopedResources": {"labelCombinationMethod": "AND", "labelFilterEntityType": "kPersistentVolumeClaim", "labelVector": [{}], "objects": [26,27], "selectedResources": [{"apiGroup": "testString", "isClusterScoped": true, "kind": "testString", "name": "testString", "resourceList": [{"entityId": 26, "name": "testString"}], "version": "testString"}]}, "snapshotId": "testString"}, "recoverProtectionGroupRunsParams": [{"archivalTargetId": 26, "protectionGroupId": "testString", "protectionGroupInstanceId": 26, "protectionGroupRunId": "testString"}], "recoverPvcsOnly": true, "recoveryRegionMigrationParams": {"currentValue": "testString", "newValue": "testString"}, "recoveryTargetConfig": {"newSourceConfig": {"source": {"id": 26}}, "recoverToNewSource": true}, "recoveryZoneMigrationParams": [{"currentValue": "testString", "newValue": "testString"}], "renameRecoveredNamespacesParams": {"prefix": "testString", "suffix": "testString"}, "skipClusterCompatibilityCheck": true, "storageClass": {"storageClassMapping": [{}], "useStorageClassMapping": true}}, "targetEnvironment": "kKubernetes", "vlanConfig": {"id": 38, "disableVlan": true}}, "recoveryAction": "RecoverNamespaces"}`
		MssqlParams := `--mssql-params={"recoverAppParams": [{"snapshotId": "snapshotId", "pointInTimeUsecs": 26, "protectionGroupId": "protectionGroupId", "protectionGroupName": "protectionGroupName", "recoverFromStandby": true, "aagInfo": {"name": "aagInfoName", "objectId": 26}, "hostInfo": {"id": "hostInfoId", "name": "hostInfoName", "environment": "kPhysical"}, "isEncrypted": true, "sqlTargetParams": {"newSourceConfig": {"keepCdc": true, "multiStageRestoreOptions": {"enableAutoSync": true, "enableMultiStageRestore": true}, "nativeLogRecoveryWithClause": "LogRecoveryWithClause", "nativeRecoveryWithClause": "RecoveryWithClause", "overwritingPolicy": "FailIfExists", "replayEntireLastLog": true, "restoreTimeUsecs": 26, "secondaryDataFilesDirList": [{"directory": "~/dir1", "filenamePattern": ".sql"}], "withNoRecovery": true, "dataFileDirectoryLocation": "~/dir1", "databaseName": "recovery-database-sql", "host": {"id": 26}, "instanceName": "database-instance-1", "logFileDirectoryLocation": "~/dir2"}, "originalSourceConfig": {"keepCdc": true, "multiStageRestoreOptions": {"enableAutoSync": true, "enableMultiStageRestore": true}, "nativeLogRecoveryWithClause": "LogRecoveryWithClause", "nativeRecoveryWithClause": "RecoveryWithClause", "overwritingPolicy": "FailIfExists", "replayEntireLastLog": true, "restoreTimeUsecs": 26, "secondaryDataFilesDirList": [{"directory": "~/dir1", "filenamePattern": ".sql"}], "withNoRecovery": true, "captureTailLogs": true, "dataFileDirectoryLocation": "~/dir1", "logFileDirectoryLocation": "~/dir2", "newDatabaseName": "recovery-database-sql-new"}, "recoverToNewSource": true}, "targetEnvironment": "kSQL"}], "recoveryAction": "RecoverApps", "vlanConfig": {"id": 38, "disableVlan": true}}`
		RequestInitiatorType := `--request-initiator-type=UIUser`

		args := []string{
			XIBMTenantID,
			Name,
			SnapshotEnvironment,
			Db2Params,
			OracleParams,
			SapHanaParams,
			PhysicalParams,
			KubernetesParams,
			MssqlParams,
			RequestInitiatorType,
		}

		It("Puts together CreateRecovery options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewCreateRecoveryCommandRunner(positiveFakeUtils, CreateRecoveryMockSender{})
			command := backuprecoveryv1.GetCreateRecoveryCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Reads JSON strings from a file when argument starts with @ symbol", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewCreateRecoveryCommandRunner(positiveFakeUtils, CreateRecoveryMockSender{})
			command := backuprecoveryv1.GetCreateRecoveryCommand(runner)

			// Set up files for all arguments that support reading a JSON string from a file.
			defer GinkgoRecover()
			Db2ParamsContents := []byte(`{"recoverDB2Params": {"concurrency": 1, "mounts": 1, "recoverToNewSource": true, "recoveryJobArguments": [{"key": "testString", "value": "testString"}], "recoveryTargetConfig": {"source": {"id": 26}}, "rollforwardDatabase": true, "snapshots": [{"snapshotId": "testString", "pointInTimeUsecs": 26, "protectionGroupId": "testString", "protectionGroupName": "testString", "recoverFromStandby": true, "objects": [{"objectId": 26, "objectName": "testString", "overwrite": true, "renameTo": "testString"}]}]}, "recoveryAction": "RecoverObjects"}`)
			Db2ParamsFileErr := os.WriteFile("tempdir/db2-params.json", Db2ParamsContents, 0644)
			if Db2ParamsFileErr != nil {
				Fail(Db2ParamsFileErr.Error())
			}
			OracleParamsContents := []byte(`{"objects": [{"snapshotId": "testString", "pointInTimeUsecs": 26, "protectionGroupId": "testString", "protectionGroupName": "testString", "recoverFromStandby": true}], "recoverAppParams": {"oracleTargetParams": {"newSourceConfig": {"host": {"id": 26}, "recoverDatabaseParams": {"dbChannels": [{"archiveLogRetentionDays": 38, "archiveLogRetentionHours": 38, "credentials": {"username": "testString", "password": "testString"}, "databaseNodeList": [{"channelCount": 38, "hostId": "testString", "port": 26, "sbtHostParams": {"sbtLibraryPath": "testString", "viewFsPath": "testString", "vipList": ["testString","anotherTestString"], "vlanInfoList": [{"gateway": "testString", "id": 38, "ipList": ["testString","anotherTestString"], "subnetIp": "testString"}]}}], "databaseUniqueName": "testString", "databaseUuid": "testString", "defaultChannelCount": 38, "dgRoleBasedBackup": {"allowBackupArchivelogOnAnyRole": false, "backupOnDgRole": "kPrimary"}, "enableDgPrimaryBackup": true, "maxHostCount": 38, "rmanBackupType": "kImageCopy"}], "granularRestoreInfo": {"granularityType": "kPDB", "pdbRestoreParams": {"dropDuplicatePDB": true, "includeInRestore": true, "pdbObjects": [{"dbId": "testString", "dbName": "testString"}], "renamePdbMap": [{"key": "testString", "value": "testString"}], "restoreToExistingCdb": true, "sourceCdbKeystorePassword": "testString", "targetCdbKeystorePassword": "testString"}}, "nfsProtocol": "kNoProtocol", "oracleArchiveLogInfo": {"archiveLogRestoreDest": "testString", "rangeInfoVec": [{"endOfRange": 26, "incarnationId": 26, "protectionGroupId": "testString", "resetLogId": 26, "startOfRange": 26, "threadId": 26}], "rangeType": "Time"}, "oracleRecoveryValidationInfo": {"createDummyInstance": true}, "recoveryMode": true, "restoreSpfileOrPfileInfo": {"fileLocation": "testString", "shouldRestoreSpfileOrPfile": true}, "restoreTimeUsecs": 26, "shellEvironmentVars": [{"key": "testString", "value": "testString"}], "useScnForRestore": true}, "recoverViewParams": {"dbChannels": [{"archiveLogRetentionDays": 38, "archiveLogRetentionHours": 38, "credentials": {"username": "testString", "password": "testString"}, "databaseNodeList": [{"channelCount": 38, "hostId": "testString", "port": 26, "sbtHostParams": {"sbtLibraryPath": "testString", "viewFsPath": "testString", "vipList": ["testString","anotherTestString"], "vlanInfoList": [{"gateway": "testString", "id": 38, "ipList": ["testString","anotherTestString"], "subnetIp": "testString"}]}}], "databaseUniqueName": "testString", "databaseUuid": "testString", "defaultChannelCount": 38, "dgRoleBasedBackup": {"allowBackupArchivelogOnAnyRole": false, "backupOnDgRole": "kPrimary"}, "enableDgPrimaryBackup": true, "maxHostCount": 38, "rmanBackupType": "kImageCopy"}], "granularRestoreInfo": {"granularityType": "kPDB", "pdbRestoreParams": {"dropDuplicatePDB": true, "includeInRestore": true, "pdbObjects": [{"dbId": "testString", "dbName": "testString"}], "renamePdbMap": [{"key": "testString", "value": "testString"}], "restoreToExistingCdb": true, "sourceCdbKeystorePassword": "testString", "targetCdbKeystorePassword": "testString"}}, "nfsProtocol": "kNoProtocol", "oracleArchiveLogInfo": {"archiveLogRestoreDest": "testString", "rangeInfoVec": [{"endOfRange": 26, "incarnationId": 26, "protectionGroupId": "testString", "resetLogId": 26, "startOfRange": 26, "threadId": 26}], "rangeType": "Time"}, "oracleRecoveryValidationInfo": {"createDummyInstance": true}, "recoveryMode": true, "restoreSpfileOrPfileInfo": {"fileLocation": "testString", "shouldRestoreSpfileOrPfile": true}, "restoreTimeUsecs": 26, "shellEvironmentVars": [{"key": "testString", "value": "testString"}], "useScnForRestore": true}, "recoveryTarget": "RecoverDatabase"}, "originalSourceConfig": {"dbChannels": [{"archiveLogRetentionDays": 38, "archiveLogRetentionHours": 38, "credentials": {"username": "testString", "password": "testString"}, "databaseNodeList": [{"channelCount": 38, "hostId": "testString", "port": 26, "sbtHostParams": {"sbtLibraryPath": "testString", "viewFsPath": "testString", "vipList": ["testString","anotherTestString"], "vlanInfoList": [{"gateway": "testString", "id": 38, "ipList": ["testString","anotherTestString"], "subnetIp": "testString"}]}}], "databaseUniqueName": "testString", "databaseUuid": "testString", "defaultChannelCount": 38, "dgRoleBasedBackup": {"allowBackupArchivelogOnAnyRole": false, "backupOnDgRole": "kPrimary"}, "enableDgPrimaryBackup": true, "maxHostCount": 38, "rmanBackupType": "kImageCopy"}], "granularRestoreInfo": {"granularityType": "kPDB", "pdbRestoreParams": {"dropDuplicatePDB": true, "includeInRestore": true, "pdbObjects": [{"dbId": "testString", "dbName": "testString"}], "renamePdbMap": [{"key": "testString", "value": "testString"}], "restoreToExistingCdb": true, "sourceCdbKeystorePassword": "testString", "targetCdbKeystorePassword": "testString"}}, "nfsProtocol": "kNoProtocol", "oracleArchiveLogInfo": {"archiveLogRestoreDest": "testString", "rangeInfoVec": [{"endOfRange": 26, "incarnationId": 26, "protectionGroupId": "testString", "resetLogId": 26, "startOfRange": 26, "threadId": 26}], "rangeType": "Time"}, "oracleRecoveryValidationInfo": {"createDummyInstance": true}, "recoveryMode": true, "restoreSpfileOrPfileInfo": {"fileLocation": "testString", "shouldRestoreSpfileOrPfile": true}, "restoreTimeUsecs": 26, "shellEvironmentVars": [{"key": "testString", "value": "testString"}], "useScnForRestore": true}, "recoverToNewSource": true}, "targetEnvironment": "kOracle", "vlanConfig": {"id": 38, "disableVlan": true}}, "recoveryAction": "RecoverApps"}`)
			OracleParamsFileErr := os.WriteFile("tempdir/oracle-params.json", OracleParamsContents, 0644)
			if OracleParamsFileErr != nil {
				Fail(OracleParamsFileErr.Error())
			}
			SapHanaParamsContents := []byte(`{"recoverSapHanaParams": {"concurrency": 1, "recoverTo": 26, "snapshots": [{"snapshotId": "testString", "pointInTimeUsecs": 26, "protectionGroupId": "testString", "protectionGroupName": "testString", "recoverFromStandby": true, "objects": [{"objectId": 26, "objectName": "testString", "overwrite": true, "renameTo": "testString"}]}], "startDatabase": true}, "recoveryAction": "RecoverObjects"}`)
			SapHanaParamsFileErr := os.WriteFile("tempdir/sap-hana-params.json", SapHanaParamsContents, 0644)
			if SapHanaParamsFileErr != nil {
				Fail(SapHanaParamsFileErr.Error())
			}
			PhysicalParamsContents := []byte(`{"objects": [{"snapshotId": "snapshotID", "pointInTimeUsecs": 26, "protectionGroupId": "protectionGroupID", "protectionGroupName": "protectionGroupName", "recoverFromStandby": true}], "recoveryAction": "RecoverPhysicalVolumes", "recoverVolumeParams": {"targetEnvironment": "kPhysical", "physicalTargetParams": {"mountTarget": {"id": 26}, "volumeMapping": [{"sourceVolumeGuid": "sourceVolumeGuid", "destinationVolumeGuid": "destinationVolumeGuid"}], "forceUnmountVolume": true, "vlanConfig": {"id": 38, "disableVlan": true}}}, "mountVolumeParams": {"targetEnvironment": "kPhysical", "physicalTargetParams": {"mountToOriginalTarget": true, "originalTargetConfig": {"serverCredentials": {"username": "Username", "password": "Password"}}, "newTargetConfig": {"mountTarget": {"id": 26}, "serverCredentials": {"username": "Username", "password": "Password"}}, "readOnlyMount": true, "volumeNames": ["volume1"], "vlanConfig": {"id": 38, "disableVlan": true}}}, "recoverFileAndFolderParams": {"filesAndFolders": [{"absolutePath": "~/folder1", "isDirectory": true, "isViewFileRecovery": true}], "targetEnvironment": "kPhysical", "physicalTargetParams": {"recoverTarget": {"id": 26}, "restoreToOriginalPaths": true, "overwriteExisting": true, "alternateRestoreDirectory": "~/dirAlt", "preserveAttributes": true, "preserveTimestamps": true, "preserveAcls": true, "continueOnError": true, "saveSuccessFiles": true, "vlanConfig": {"id": 38, "disableVlan": true}, "restoreEntityType": "kRegular"}}, "downloadFileAndFolderParams": {"expiryTimeUsecs": 26, "filesAndFolders": [{"absolutePath": "~/folder1", "isDirectory": true, "isViewFileRecovery": true}], "downloadFilePath": "~/downloadFile"}, "systemRecoveryParams": {"fullNasPath": "~/nas"}}`)
			PhysicalParamsFileErr := os.WriteFile("tempdir/physical-params.json", PhysicalParamsContents, 0644)
			if PhysicalParamsFileErr != nil {
				Fail(PhysicalParamsFileErr.Error())
			}
			KubernetesParamsContents := []byte(`{"downloadFileAndFolderParams": {"expiryTimeUsecs": 26, "filesAndFolders": [{"absolutePath": "~/folder1", "isDirectory": true, "isViewFileRecovery": true}], "downloadFilePath": "testString"}, "objects": [{"snapshotId": "snapshotID", "pointInTimeUsecs": 26, "protectionGroupId": "protectionGroupID", "protectionGroupName": "protectionGroupName", "recoverFromStandby": true}], "recoverFileAndFolderParams": {"filesAndFolders": [{"absolutePath": "~/folder1", "isDirectory": true, "isViewFileRecovery": true}], "kubernetesTargetParams": {"continueOnError": true, "newTargetConfig": {"absolutePath": "testString", "targetNamespace": {"id": 26}, "targetPvc": {"id": 26}, "targetSource": {"id": 26}}, "originalTargetConfig": {"alternatePath": "testString", "recoverToOriginalPath": true}, "overwriteExisting": true, "preserveAttributes": true, "recoverToOriginalTarget": true, "vlanConfig": {"id": 38, "disableVlan": true}}, "targetEnvironment": "kKubernetes"}, "recoverNamespaceParams": {"kubernetesTargetParams": {"excludeParams": {"labelCombinationMethod": "AND", "labelFilterEntityType": "kPersistentVolumeClaim", "labelVector": [{}], "objects": [26,27], "selectedResources": [{"apiGroup": "testString", "isClusterScoped": true, "kind": "testString", "name": "testString", "resourceList": [{"entityId": 26, "name": "testString"}], "version": "testString"}]}, "excludedPvcs": [{}], "includeParams": {"labelCombinationMethod": "AND", "labelFilterEntityType": "kPersistentVolumeClaim", "labelVector": [{}], "objects": [26,27], "selectedResources": [{"apiGroup": "testString", "isClusterScoped": true, "kind": "testString", "name": "testString", "resourceList": [{"entityId": 26, "name": "testString"}], "version": "testString"}]}, "objects": [{"snapshotId": "testString", "pointInTimeUsecs": 26, "protectionGroupId": "testString", "protectionGroupName": "testString", "recoverFromStandby": true, "excludeParams": {"labelCombinationMethod": "AND", "labelFilterEntityType": "kPersistentVolumeClaim", "labelVector": [{}], "objects": [26,27], "selectedResources": [{"apiGroup": "testString", "isClusterScoped": true, "kind": "testString", "name": "testString", "resourceList": [{"entityId": 26, "name": "testString"}], "version": "testString"}]}, "includeParams": {"labelCombinationMethod": "AND", "labelFilterEntityType": "kPersistentVolumeClaim", "labelVector": [{}], "objects": [26,27], "selectedResources": [{"apiGroup": "testString", "isClusterScoped": true, "kind": "testString", "name": "testString", "resourceList": [{"entityId": 26, "name": "testString"}], "version": "testString"}]}, "recoverPvcsOnly": true, "restoreHooks": [{"labelSelector": [{}], "name": "testString", "postHookErrorPolicy": "kFail", "postRecoveryHooks": [{"command": "testString", "commandTimeoutSecs": 38, "containerName": "testString", "waitForReady": true, "waitTimeoutSecs": 38}], "preRecoveryHookTimeoutSecs": 38, "preRecoveryHooks": [{"command": "testString", "containerImage": "testString", "containerName": "testString", "volumeMounts": [{"mountPath": "testString", "name": "testString"}]}]}], "storageClass": {"storageClassMapping": [{}], "useStorageClassMapping": true}, "unbindPvcs": true}], "recoverClusterScopedResources": {"excludedClusterScopedResources": {"labelCombinationMethod": "AND", "labelFilterEntityType": "kPersistentVolumeClaim", "labelVector": [{}], "objects": [26,27], "selectedResources": [{"apiGroup": "testString", "isClusterScoped": true, "kind": "testString", "name": "testString", "resourceList": [{"entityId": 26, "name": "testString"}], "version": "testString"}]}, "includedClusterScopedResources": {"labelCombinationMethod": "AND", "labelFilterEntityType": "kPersistentVolumeClaim", "labelVector": [{}], "objects": [26,27], "selectedResources": [{"apiGroup": "testString", "isClusterScoped": true, "kind": "testString", "name": "testString", "resourceList": [{"entityId": 26, "name": "testString"}], "version": "testString"}]}, "snapshotId": "testString"}, "recoverProtectionGroupRunsParams": [{"archivalTargetId": 26, "protectionGroupId": "testString", "protectionGroupInstanceId": 26, "protectionGroupRunId": "testString"}], "recoverPvcsOnly": true, "recoveryRegionMigrationParams": {"currentValue": "testString", "newValue": "testString"}, "recoveryTargetConfig": {"newSourceConfig": {"source": {"id": 26}}, "recoverToNewSource": true}, "recoveryZoneMigrationParams": [{"currentValue": "testString", "newValue": "testString"}], "renameRecoveredNamespacesParams": {"prefix": "testString", "suffix": "testString"}, "skipClusterCompatibilityCheck": true, "storageClass": {"storageClassMapping": [{}], "useStorageClassMapping": true}}, "targetEnvironment": "kKubernetes", "vlanConfig": {"id": 38, "disableVlan": true}}, "recoveryAction": "RecoverNamespaces"}`)
			KubernetesParamsFileErr := os.WriteFile("tempdir/kubernetes-params.json", KubernetesParamsContents, 0644)
			if KubernetesParamsFileErr != nil {
				Fail(KubernetesParamsFileErr.Error())
			}
			MssqlParamsContents := []byte(`{"recoverAppParams": [{"snapshotId": "snapshotId", "pointInTimeUsecs": 26, "protectionGroupId": "protectionGroupId", "protectionGroupName": "protectionGroupName", "recoverFromStandby": true, "aagInfo": {"name": "aagInfoName", "objectId": 26}, "hostInfo": {"id": "hostInfoId", "name": "hostInfoName", "environment": "kPhysical"}, "isEncrypted": true, "sqlTargetParams": {"newSourceConfig": {"keepCdc": true, "multiStageRestoreOptions": {"enableAutoSync": true, "enableMultiStageRestore": true}, "nativeLogRecoveryWithClause": "LogRecoveryWithClause", "nativeRecoveryWithClause": "RecoveryWithClause", "overwritingPolicy": "FailIfExists", "replayEntireLastLog": true, "restoreTimeUsecs": 26, "secondaryDataFilesDirList": [{"directory": "~/dir1", "filenamePattern": ".sql"}], "withNoRecovery": true, "dataFileDirectoryLocation": "~/dir1", "databaseName": "recovery-database-sql", "host": {"id": 26}, "instanceName": "database-instance-1", "logFileDirectoryLocation": "~/dir2"}, "originalSourceConfig": {"keepCdc": true, "multiStageRestoreOptions": {"enableAutoSync": true, "enableMultiStageRestore": true}, "nativeLogRecoveryWithClause": "LogRecoveryWithClause", "nativeRecoveryWithClause": "RecoveryWithClause", "overwritingPolicy": "FailIfExists", "replayEntireLastLog": true, "restoreTimeUsecs": 26, "secondaryDataFilesDirList": [{"directory": "~/dir1", "filenamePattern": ".sql"}], "withNoRecovery": true, "captureTailLogs": true, "dataFileDirectoryLocation": "~/dir1", "logFileDirectoryLocation": "~/dir2", "newDatabaseName": "recovery-database-sql-new"}, "recoverToNewSource": true}, "targetEnvironment": "kSQL"}], "recoveryAction": "RecoverApps", "vlanConfig": {"id": 38, "disableVlan": true}}`)
			MssqlParamsFileErr := os.WriteFile("tempdir/mssql-params.json", MssqlParamsContents, 0644)
			if MssqlParamsFileErr != nil {
				Fail(MssqlParamsFileErr.Error())
			}

			XIBMTenantID := `--xibm-tenant-id=tenantId`
			Name := `--name=create-recovery`
			SnapshotEnvironment := `--snapshot-environment=kPhysical`
			Db2Params := `--db2-params=@tempdir/db2-params.json`
			OracleParams := `--oracle-params=@tempdir/oracle-params.json`
			SapHanaParams := `--sap-hana-params=@tempdir/sap-hana-params.json`
			PhysicalParams := `--physical-params=@tempdir/physical-params.json`
			KubernetesParams := `--kubernetes-params=@tempdir/kubernetes-params.json`
			MssqlParams := `--mssql-params=@tempdir/mssql-params.json`
			RequestInitiatorType := `--request-initiator-type=UIUser`

			argsWithFiles := []string{
				XIBMTenantID,
				Name,
				SnapshotEnvironment,
				Db2Params,
				OracleParams,
				SapHanaParams,
				PhysicalParams,
				KubernetesParams,
				MssqlParams,
				RequestInitiatorType,
			}
			command.SetArgs(argsWithFiles)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for CreateRecovery", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewCreateRecoveryCommandRunner(negativeFakeUtils, CreateRecoveryErrorSender{})
			command := backuprecoveryv1.GetCreateRecoveryCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("GetRecoveryByID", func() {
		// put together mock arguments
		ID := `--id=testString`
		XIBMTenantID := `--xibm-tenant-id=tenantId`

		args := []string{
			ID,
			XIBMTenantID,
		}

		It("Puts together GetRecoveryByID options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetRecoveryByIDCommandRunner(positiveFakeUtils, GetRecoveryByIDMockSender{})
			command := backuprecoveryv1.GetGetRecoveryByIDCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for GetRecoveryByID", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetRecoveryByIDCommandRunner(negativeFakeUtils, GetRecoveryByIDErrorSender{})
			command := backuprecoveryv1.GetGetRecoveryByIDCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("CancelRecoveryByID", func() {
		// put together mock arguments
		ID := `--id=testString`

		args := []string{
			ID,
		}

		It("Puts together CancelRecoveryByID options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewCancelRecoveryByIDCommandRunner(positiveFakeUtils, CancelRecoveryByIDMockSender{})
			command := backuprecoveryv1.GetCancelRecoveryByIDCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for CancelRecoveryByID", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewCancelRecoveryByIDCommandRunner(negativeFakeUtils, CancelRecoveryByIDErrorSender{})
			command := backuprecoveryv1.GetCancelRecoveryByIDCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("DownloadFilesFromRecovery", func() {
		// put together mock arguments
		ID := `--id=testString`
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		StartOffset := `--start-offset=26`
		Length := `--length=26`
		FileType := `--file-type=fileType`
		SourceName := `--source-name=sourceName`
		StartTime := `--start-time=startTime`
		IncludeTenants := `--include-tenants=true`

		args := []string{
			ID,
			XIBMTenantID,
			StartOffset,
			Length,
			FileType,
			SourceName,
			StartTime,
			IncludeTenants,
		}

		It("Puts together DownloadFilesFromRecovery options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewDownloadFilesFromRecoveryCommandRunner(positiveFakeUtils, DownloadFilesFromRecoveryMockSender{})
			command := backuprecoveryv1.GetDownloadFilesFromRecoveryCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for DownloadFilesFromRecovery", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewDownloadFilesFromRecoveryCommandRunner(negativeFakeUtils, DownloadFilesFromRecoveryErrorSender{})
			command := backuprecoveryv1.GetDownloadFilesFromRecoveryCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("GetDataSourceConnections", func() {
		// put together mock arguments
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		ConnectionIds := `--connection-ids=connectionId1,connectionId2`
		ConnectionNames := `--connection-names=connectionName1,connectionName2`

		args := []string{
			XIBMTenantID,
			ConnectionIds,
			ConnectionNames,
		}

		It("Puts together GetDataSourceConnections options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetDataSourceConnectionsCommandRunner(positiveFakeUtils, GetDataSourceConnectionsMockSender{})
			command := backuprecoveryv1.GetGetDataSourceConnectionsCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for GetDataSourceConnections", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetDataSourceConnectionsCommandRunner(negativeFakeUtils, GetDataSourceConnectionsErrorSender{})
			command := backuprecoveryv1.GetGetDataSourceConnectionsCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("CreateDataSourceConnection", func() {
		// put together mock arguments
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		ConnectionName := `--connection-name=data-source-connection`
		ConnectionEnvType := `--connection-env-type=kRoksVpc`

		args := []string{
			XIBMTenantID,
			ConnectionName,
			ConnectionEnvType,
		}

		It("Puts together CreateDataSourceConnection options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewCreateDataSourceConnectionCommandRunner(positiveFakeUtils, CreateDataSourceConnectionMockSender{})
			command := backuprecoveryv1.GetCreateDataSourceConnectionCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for CreateDataSourceConnection", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewCreateDataSourceConnectionCommandRunner(negativeFakeUtils, CreateDataSourceConnectionErrorSender{})
			command := backuprecoveryv1.GetCreateDataSourceConnectionCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("DeleteDataSourceConnection", func() {
		// put together mock arguments
		ConnectionID := `--connection-id=testString`
		XIBMTenantID := `--xibm-tenant-id=tenantId`

		args := []string{
			ConnectionID,
			XIBMTenantID,
		}

		It("Puts together DeleteDataSourceConnection options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewDeleteDataSourceConnectionCommandRunner(positiveFakeUtils, DeleteDataSourceConnectionMockSender{})
			command := backuprecoveryv1.GetDeleteDataSourceConnectionCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for DeleteDataSourceConnection", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewDeleteDataSourceConnectionCommandRunner(negativeFakeUtils, DeleteDataSourceConnectionErrorSender{})
			command := backuprecoveryv1.GetDeleteDataSourceConnectionCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("PatchDataSourceConnection", func() {
		// put together mock arguments
		ConnectionID := `--connection-id=connectionId`
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		ConnectionName := `--connection-name=connectionName`

		args := []string{
			ConnectionID,
			XIBMTenantID,
			ConnectionName,
		}

		It("Puts together PatchDataSourceConnection options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewPatchDataSourceConnectionCommandRunner(positiveFakeUtils, PatchDataSourceConnectionMockSender{})
			command := backuprecoveryv1.GetPatchDataSourceConnectionCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for PatchDataSourceConnection", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewPatchDataSourceConnectionCommandRunner(negativeFakeUtils, PatchDataSourceConnectionErrorSender{})
			command := backuprecoveryv1.GetPatchDataSourceConnectionCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("GenerateDataSourceConnectionRegistrationToken", func() {
		// put together mock arguments
		ConnectionID := `--connection-id=testString`
		XIBMTenantID := `--xibm-tenant-id=tenantId`

		args := []string{
			ConnectionID,
			XIBMTenantID,
		}

		It("Puts together GenerateDataSourceConnectionRegistrationToken options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGenerateDataSourceConnectionRegistrationTokenCommandRunner(positiveFakeUtils, GenerateDataSourceConnectionRegistrationTokenMockSender{})
			command := backuprecoveryv1.GetGenerateDataSourceConnectionRegistrationTokenCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for GenerateDataSourceConnectionRegistrationToken", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGenerateDataSourceConnectionRegistrationTokenCommandRunner(negativeFakeUtils, GenerateDataSourceConnectionRegistrationTokenErrorSender{})
			command := backuprecoveryv1.GetGenerateDataSourceConnectionRegistrationTokenCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("ListConnectorAgents", func() {
		// put together mock arguments
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		TenantID := `--tenant-id=testString`
		ConnectionNames := `--connection-names=testString,anotherTestString`
		ConnectionIds := `--connection-ids=26,27`

		args := []string{
			XIBMTenantID,
			TenantID,
			ConnectionNames,
			ConnectionIds,
		}

		It("Puts together ListConnectorAgents options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewListConnectorAgentsCommandRunner(positiveFakeUtils, ListConnectorAgentsMockSender{})
			command := backuprecoveryv1.GetListConnectorAgentsCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for ListConnectorAgents", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewListConnectorAgentsCommandRunner(negativeFakeUtils, ListConnectorAgentsErrorSender{})
			command := backuprecoveryv1.GetListConnectorAgentsCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("GetConnectorAgentConfig", func() {
		// put together mock arguments
		XIBMTenantID := `--xibm-tenant-id=tenantId`

		args := []string{
			XIBMTenantID,
		}

		It("Puts together GetConnectorAgentConfig options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetConnectorAgentConfigCommandRunner(positiveFakeUtils, GetConnectorAgentConfigMockSender{})
			command := backuprecoveryv1.GetGetConnectorAgentConfigCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for GetConnectorAgentConfig", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetConnectorAgentConfigCommandRunner(negativeFakeUtils, GetConnectorAgentConfigErrorSender{})
			command := backuprecoveryv1.GetGetConnectorAgentConfigCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("UpgradeConnectorAgents", func() {
		// put together mock arguments
		TenantIds := `--tenant-ids=testString,anotherTestString`
		ConnectionIds := `--connection-ids=26,27`
		RetryForever := `--retry-forever=true`

		args := []string{
			TenantIds,
			ConnectionIds,
			RetryForever,
		}

		It("Puts together UpgradeConnectorAgents options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewUpgradeConnectorAgentsCommandRunner(positiveFakeUtils, UpgradeConnectorAgentsMockSender{})
			command := backuprecoveryv1.GetUpgradeConnectorAgentsCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for UpgradeConnectorAgents", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewUpgradeConnectorAgentsCommandRunner(negativeFakeUtils, UpgradeConnectorAgentsErrorSender{})
			command := backuprecoveryv1.GetUpgradeConnectorAgentsCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("GetConnectorAgentsUpgradeStatus", func() {
		// put together mock arguments
		UpgradeID := `--upgrade-id=9fab83da-98cb-4f18-a7ba-b6f0435c9673`
		TenantIds := `--tenant-ids=testString,anotherTestString`
		ConnectionIds := `--connection-ids=26,27`

		args := []string{
			UpgradeID,
			TenantIds,
			ConnectionIds,
		}

		It("Puts together GetConnectorAgentsUpgradeStatus options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetConnectorAgentsUpgradeStatusCommandRunner(positiveFakeUtils, GetConnectorAgentsUpgradeStatusMockSender{})
			command := backuprecoveryv1.GetGetConnectorAgentsUpgradeStatusCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for GetConnectorAgentsUpgradeStatus", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetConnectorAgentsUpgradeStatusCommandRunner(negativeFakeUtils, GetConnectorAgentsUpgradeStatusErrorSender{})
			command := backuprecoveryv1.GetGetConnectorAgentsUpgradeStatusCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("RegisterConnectorAgent", func() {
		// put together mock arguments
		RegistrationToken := `--registration-token=testString`
		ConnectionName := `--connection-name=testString`
		JoinExistingConnection := `--join-existing-connection=false`

		args := []string{
			RegistrationToken,
			ConnectionName,
			JoinExistingConnection,
		}

		It("Puts together RegisterConnectorAgent options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewRegisterConnectorAgentCommandRunner(positiveFakeUtils, RegisterConnectorAgentMockSender{})
			command := backuprecoveryv1.GetRegisterConnectorAgentCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for RegisterConnectorAgent", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewRegisterConnectorAgentCommandRunner(negativeFakeUtils, RegisterConnectorAgentErrorSender{})
			command := backuprecoveryv1.GetRegisterConnectorAgentCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("UnregisterConnectorAgent", func() {
		// put together mock arguments

		args := []string{
		}

		It("Puts together UnregisterConnectorAgent options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewUnregisterConnectorAgentCommandRunner(positiveFakeUtils, UnregisterConnectorAgentMockSender{})
			command := backuprecoveryv1.GetUnregisterConnectorAgentCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for UnregisterConnectorAgent", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewUnregisterConnectorAgentCommandRunner(negativeFakeUtils, UnregisterConnectorAgentErrorSender{})
			command := backuprecoveryv1.GetUnregisterConnectorAgentCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("GetDataSourceConnectors", func() {
		// put together mock arguments
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		ConnectorIds := `--connector-ids=connectorId1,connectorId2`
		ConnectorNames := `--connector-names=connectionName1,connectionName2`
		ConnectionID := `--connection-id=testString`

		args := []string{
			XIBMTenantID,
			ConnectorIds,
			ConnectorNames,
			ConnectionID,
		}

		It("Puts together GetDataSourceConnectors options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetDataSourceConnectorsCommandRunner(positiveFakeUtils, GetDataSourceConnectorsMockSender{})
			command := backuprecoveryv1.GetGetDataSourceConnectorsCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for GetDataSourceConnectors", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetDataSourceConnectorsCommandRunner(negativeFakeUtils, GetDataSourceConnectorsErrorSender{})
			command := backuprecoveryv1.GetGetDataSourceConnectorsCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("DeleteDataSourceConnector", func() {
		// put together mock arguments
		ConnectorID := `--connector-id=connectorId`
		XIBMTenantID := `--xibm-tenant-id=tenantId`

		args := []string{
			ConnectorID,
			XIBMTenantID,
		}

		It("Puts together DeleteDataSourceConnector options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewDeleteDataSourceConnectorCommandRunner(positiveFakeUtils, DeleteDataSourceConnectorMockSender{})
			command := backuprecoveryv1.GetDeleteDataSourceConnectorCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for DeleteDataSourceConnector", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewDeleteDataSourceConnectorCommandRunner(negativeFakeUtils, DeleteDataSourceConnectorErrorSender{})
			command := backuprecoveryv1.GetDeleteDataSourceConnectorCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("PatchDataSourceConnector", func() {
		// put together mock arguments
		ConnectorID := `--connector-id=connectorID`
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		ConnectorName := `--connector-name=connectorName`

		args := []string{
			ConnectorID,
			XIBMTenantID,
			ConnectorName,
		}

		It("Puts together PatchDataSourceConnector options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewPatchDataSourceConnectorCommandRunner(positiveFakeUtils, PatchDataSourceConnectorMockSender{})
			command := backuprecoveryv1.GetPatchDataSourceConnectorCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for PatchDataSourceConnector", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewPatchDataSourceConnectorCommandRunner(negativeFakeUtils, PatchDataSourceConnectorErrorSender{})
			command := backuprecoveryv1.GetPatchDataSourceConnectorCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("CreateAccessToken", func() {
		// put together mock arguments
		Username := `--username=testString`
		Password := `--password=testString`
		Domain := `--domain=testString`

		args := []string{
			Username,
			Password,
			Domain,
		}

		It("Puts together CreateAccessToken options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewCreateAccessTokenCommandRunner(positiveFakeUtils, CreateAccessTokenMockSender{})
			command := backuprecoveryv1.GetCreateAccessTokenCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for CreateAccessToken", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewCreateAccessTokenCommandRunner(negativeFakeUtils, CreateAccessTokenErrorSender{})
			command := backuprecoveryv1.GetCreateAccessTokenCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("GenerateAccessToken", func() {
		// put together mock arguments
		Certificate := `--certificate=testString`
		Domain := `--domain=testString`
		OtpCode := `--otp-code=testString`
		OtpType := `--otp-type=Totp`
		Password := `--password=testString`
		PrivateKey := `--private-key=testString`
		Username := `--username=testString`

		args := []string{
			Certificate,
			Domain,
			OtpCode,
			OtpType,
			Password,
			PrivateKey,
			Username,
		}

		It("Puts together GenerateAccessToken options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGenerateAccessTokenCommandRunner(positiveFakeUtils, GenerateAccessTokenMockSender{})
			command := backuprecoveryv1.GetGenerateAccessTokenCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for GenerateAccessToken", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGenerateAccessTokenCommandRunner(negativeFakeUtils, GenerateAccessTokenErrorSender{})
			command := backuprecoveryv1.GetGenerateAccessTokenCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("DownloadAgent", func() {
		// put together mock arguments
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		Platform := `--platform=kWindows`
		LinuxParams := `--linux-params={"packageType": "kScript"}`
		SapHanaParams := `--sap-hana-params={"agentType": "kJava", "packageType": "kScript"}`
		SapOracleParams := `--sap-oracle-params={"packageType": "kScript"}`
		OutputFile := `--output-file=tempdir/test-output.txt`

		args := []string{
			XIBMTenantID,
			Platform,
			LinuxParams,
			SapHanaParams,
			SapOracleParams,
			OutputFile,
		}

		It("Puts together DownloadAgent options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewDownloadAgentCommandRunner(positiveFakeUtils, DownloadAgentMockSender{})
			command := backuprecoveryv1.GetDownloadAgentCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Reads JSON strings from a file when argument starts with @ symbol", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewDownloadAgentCommandRunner(positiveFakeUtils, DownloadAgentMockSender{})
			command := backuprecoveryv1.GetDownloadAgentCommand(runner)

			// Set up files for all arguments that support reading a JSON string from a file.
			defer GinkgoRecover()
			LinuxParamsContents := []byte(`{"packageType": "kScript"}`)
			LinuxParamsFileErr := os.WriteFile("tempdir/linux-params.json", LinuxParamsContents, 0644)
			if LinuxParamsFileErr != nil {
				Fail(LinuxParamsFileErr.Error())
			}
			SapHanaParamsContents := []byte(`{"agentType": "kJava", "packageType": "kScript"}`)
			SapHanaParamsFileErr := os.WriteFile("tempdir/sap-hana-params.json", SapHanaParamsContents, 0644)
			if SapHanaParamsFileErr != nil {
				Fail(SapHanaParamsFileErr.Error())
			}
			SapOracleParamsContents := []byte(`{"packageType": "kScript"}`)
			SapOracleParamsFileErr := os.WriteFile("tempdir/sap-oracle-params.json", SapOracleParamsContents, 0644)
			if SapOracleParamsFileErr != nil {
				Fail(SapOracleParamsFileErr.Error())
			}

			XIBMTenantID := `--xibm-tenant-id=tenantId`
			Platform := `--platform=kWindows`
			LinuxParams := `--linux-params=@tempdir/linux-params.json`
			SapHanaParams := `--sap-hana-params=@tempdir/sap-hana-params.json`
			SapOracleParams := `--sap-oracle-params=@tempdir/sap-oracle-params.json`

			argsWithFiles := []string{
				XIBMTenantID,
				Platform,
				LinuxParams,
				SapHanaParams,
				SapOracleParams,
				OutputFile,
			}
			command.SetArgs(argsWithFiles)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for DownloadAgent", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewDownloadAgentCommandRunner(negativeFakeUtils, DownloadAgentErrorSender{})
			command := backuprecoveryv1.GetDownloadAgentCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("GetConnectorMetadata", func() {
		// put together mock arguments
		XIBMTenantID := `--xibm-tenant-id=tenantId`

		args := []string{
			XIBMTenantID,
		}

		It("Puts together GetConnectorMetadata options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetConnectorMetadataCommandRunner(positiveFakeUtils, GetConnectorMetadataMockSender{})
			command := backuprecoveryv1.GetGetConnectorMetadataCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for GetConnectorMetadata", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetConnectorMetadataCommandRunner(negativeFakeUtils, GetConnectorMetadataErrorSender{})
			command := backuprecoveryv1.GetGetConnectorMetadataCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("GetDataSourceConnectorLogs", func() {
		// put together mock arguments

		args := []string{
		}

		It("Puts together GetDataSourceConnectorLogs options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetDataSourceConnectorLogsCommandRunner(positiveFakeUtils, GetDataSourceConnectorLogsMockSender{})
			command := backuprecoveryv1.GetGetDataSourceConnectorLogsCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for GetDataSourceConnectorLogs", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetDataSourceConnectorLogsCommandRunner(negativeFakeUtils, GetDataSourceConnectorLogsErrorSender{})
			command := backuprecoveryv1.GetGetDataSourceConnectorLogsCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("RegisterDataSourceConnector", func() {
		// put together mock arguments
		RegistrationToken := `--registration-token=testString`
		ConnectorID := `--connector-id=26`

		args := []string{
			RegistrationToken,
			ConnectorID,
		}

		It("Puts together RegisterDataSourceConnector options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewRegisterDataSourceConnectorCommandRunner(positiveFakeUtils, RegisterDataSourceConnectorMockSender{})
			command := backuprecoveryv1.GetRegisterDataSourceConnectorCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for RegisterDataSourceConnector", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewRegisterDataSourceConnectorCommandRunner(negativeFakeUtils, RegisterDataSourceConnectorErrorSender{})
			command := backuprecoveryv1.GetRegisterDataSourceConnectorCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("GetDataSourceConnectorStatus", func() {
		// put together mock arguments

		args := []string{
		}

		It("Puts together GetDataSourceConnectorStatus options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetDataSourceConnectorStatusCommandRunner(positiveFakeUtils, GetDataSourceConnectorStatusMockSender{})
			command := backuprecoveryv1.GetGetDataSourceConnectorStatusCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for GetDataSourceConnectorStatus", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetDataSourceConnectorStatusCommandRunner(negativeFakeUtils, GetDataSourceConnectorStatusErrorSender{})
			command := backuprecoveryv1.GetGetDataSourceConnectorStatusCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("GetBatchVaultsFailoverStatus", func() {
		// put together mock arguments
		CloudType := `--cloud-type=ibm`
		VaultIds := `--vault-ids=26,27`
		XIBMTenantID := `--xibm-tenant-id=tenantId`

		args := []string{
			CloudType,
			VaultIds,
			XIBMTenantID,
		}

		It("Puts together GetBatchVaultsFailoverStatus options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetBatchVaultsFailoverStatusCommandRunner(positiveFakeUtils, GetBatchVaultsFailoverStatusMockSender{})
			command := backuprecoveryv1.GetGetBatchVaultsFailoverStatusCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for GetBatchVaultsFailoverStatus", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetBatchVaultsFailoverStatusCommandRunner(negativeFakeUtils, GetBatchVaultsFailoverStatusErrorSender{})
			command := backuprecoveryv1.GetGetBatchVaultsFailoverStatusCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("InitVaultsFailover", func() {
		// put together mock arguments
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		CloudType := `--cloud-type=ibm`
		FailoverRequestParams := `--failover-request-params={"vaultId": 26}`

		args := []string{
			XIBMTenantID,
			CloudType,
			FailoverRequestParams,
		}

		It("Puts together InitVaultsFailover options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewInitVaultsFailoverCommandRunner(positiveFakeUtils, InitVaultsFailoverMockSender{})
			command := backuprecoveryv1.GetInitVaultsFailoverCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Reads JSON strings from a file when argument starts with @ symbol", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewInitVaultsFailoverCommandRunner(positiveFakeUtils, InitVaultsFailoverMockSender{})
			command := backuprecoveryv1.GetInitVaultsFailoverCommand(runner)

			// Set up files for all arguments that support reading a JSON string from a file.
			defer GinkgoRecover()
			FailoverRequestParamsContents := []byte(`{"vaultId": 26}`)
			FailoverRequestParamsFileErr := os.WriteFile("tempdir/failover-request-params.json", FailoverRequestParamsContents, 0644)
			if FailoverRequestParamsFileErr != nil {
				Fail(FailoverRequestParamsFileErr.Error())
			}

			XIBMTenantID := `--xibm-tenant-id=tenantId`
			CloudType := `--cloud-type=ibm`
			FailoverRequestParams := `--failover-request-params=@tempdir/failover-request-params.json`

			argsWithFiles := []string{
				XIBMTenantID,
				CloudType,
				FailoverRequestParams,
			}
			command.SetArgs(argsWithFiles)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for InitVaultsFailover", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewInitVaultsFailoverCommandRunner(negativeFakeUtils, InitVaultsFailoverErrorSender{})
			command := backuprecoveryv1.GetInitVaultsFailoverCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("GetObjectSnapshots", func() {
		// put together mock arguments
		ID := `--id=26`
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		FromTimeUsecs := `--from-time-usecs=26`
		ToTimeUsecs := `--to-time-usecs=26`
		RunStartFromTimeUsecs := `--run-start-from-time-usecs=26`
		RunStartToTimeUsecs := `--run-start-to-time-usecs=26`
		SnapshotActions := `--snapshot-actions=RecoverVMs,RecoverFiles,InstantVolumeMount,RecoverVmDisks,MountVolumes,RecoverVApps,RecoverRDS,RecoverAurora,RecoverS3Buckets,RecoverApps,RecoverNasVolume,RecoverPhysicalVolumes,RecoverSystem,RecoverSanVolumes,RecoverNamespaces,RecoverObjects,DownloadFilesAndFolders,RecoverPublicFolders,RecoverVAppTemplates,RecoverMailbox,RecoverOneDrive,RecoverMsTeam,RecoverMsGroup,RecoverSharePoint,ConvertToPst,RecoverSfdcRecords,RecoverAzureSQL,DownloadChats,RecoverRDSPostgres,RecoverMailboxCSM,RecoverOneDriveCSM,RecoverSharePointCSM`
		RunTypes := `--run-types=kRegular,kFull,kLog,kSystem,kHydrateCDP,kStorageArraySnapshot`
		ProtectionGroupIds := `--protection-group-ids=protectionGroupId1`
		RunInstanceIds := `--run-instance-ids=26,27`
		RegionIds := `--region-ids=regionId1`
		ObjectActionKeys := `--object-action-keys=kVMware,kHyperV,kVCD,kAzure,kGCP,kKVM,kAcropolis,kAWS,kAWSNative,kAwsS3,kAWSSnapshotManager,kRDSSnapshotManager,kAuroraSnapshotManager,kAwsRDSPostgresBackup,kAwsRDSPostgres,kAwsAuroraPostgres,kAzureNative,kAzureSQL,kAzureSnapshotManager,kPhysical,kPhysicalFiles,kGPFS,kElastifile,kNetapp,kGenericNas,kIsilon,kFlashBlade,kPure,kIbmFlashSystem,kSQL,kExchange,kAD,kOracle,kView,kRemoteAdapter,kO365,kO365PublicFolders,kO365Teams,kO365Group,kO365Exchange,kO365OneDrive,kO365Sharepoint,kKubernetes,kCassandra,kMongoDB,kCouchbase,kHdfs,kHive,kHBase,kSAPHANA,kDB2,kUDA,kSfdc,kO365ExchangeCSM,kO365OneDriveCSM,kO365SharepointCSM`

		args := []string{
			ID,
			XIBMTenantID,
			FromTimeUsecs,
			ToTimeUsecs,
			RunStartFromTimeUsecs,
			RunStartToTimeUsecs,
			SnapshotActions,
			RunTypes,
			ProtectionGroupIds,
			RunInstanceIds,
			RegionIds,
			ObjectActionKeys,
		}

		It("Puts together GetObjectSnapshots options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetObjectSnapshotsCommandRunner(positiveFakeUtils, GetObjectSnapshotsMockSender{})
			command := backuprecoveryv1.GetGetObjectSnapshotsCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for GetObjectSnapshots", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetObjectSnapshotsCommandRunner(negativeFakeUtils, GetObjectSnapshotsErrorSender{})
			command := backuprecoveryv1.GetGetObjectSnapshotsCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("ConstructMetaInfo", func() {
		// put together mock arguments
		SnapshotID := `--snapshot-id=testString`
		Environment := `--environment=kVMware`
		KubernetesParams := `--kubernetes-params={"objectId": 26}`
		OracleParams := `--oracle-params={"fetchRacInfoOnly": true, "targetRacConfigParams": {"spfileLocation": "testString", "targetRacNodeInfoVec": [{"hostAgentId": "testString", "hostFqdn": "testString", "sourceInstanceName": "testString", "targetInstanceName": "testString"}]}, "baseDir": "testString", "dbFileDestination": "testString", "dbName": "testString", "homeDir": "testString", "isClone": true, "isDisasterRecovery": true, "isGranularRestore": true, "isRecoveryValidation": true}`
		SfdcParams := `--sfdc-params={"metaInfoType": "DependentObjects", "objectName": "testString"}`

		args := []string{
			SnapshotID,
			Environment,
			KubernetesParams,
			OracleParams,
			SfdcParams,
		}

		It("Puts together ConstructMetaInfo options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewConstructMetaInfoCommandRunner(positiveFakeUtils, ConstructMetaInfoMockSender{})
			command := backuprecoveryv1.GetConstructMetaInfoCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Reads JSON strings from a file when argument starts with @ symbol", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewConstructMetaInfoCommandRunner(positiveFakeUtils, ConstructMetaInfoMockSender{})
			command := backuprecoveryv1.GetConstructMetaInfoCommand(runner)

			// Set up files for all arguments that support reading a JSON string from a file.
			defer GinkgoRecover()
			KubernetesParamsContents := []byte(`{"objectId": 26}`)
			KubernetesParamsFileErr := os.WriteFile("tempdir/kubernetes-params.json", KubernetesParamsContents, 0644)
			if KubernetesParamsFileErr != nil {
				Fail(KubernetesParamsFileErr.Error())
			}
			OracleParamsContents := []byte(`{"fetchRacInfoOnly": true, "targetRacConfigParams": {"spfileLocation": "testString", "targetRacNodeInfoVec": [{"hostAgentId": "testString", "hostFqdn": "testString", "sourceInstanceName": "testString", "targetInstanceName": "testString"}]}, "baseDir": "testString", "dbFileDestination": "testString", "dbName": "testString", "homeDir": "testString", "isClone": true, "isDisasterRecovery": true, "isGranularRestore": true, "isRecoveryValidation": true}`)
			OracleParamsFileErr := os.WriteFile("tempdir/oracle-params.json", OracleParamsContents, 0644)
			if OracleParamsFileErr != nil {
				Fail(OracleParamsFileErr.Error())
			}
			SfdcParamsContents := []byte(`{"metaInfoType": "DependentObjects", "objectName": "testString"}`)
			SfdcParamsFileErr := os.WriteFile("tempdir/sfdc-params.json", SfdcParamsContents, 0644)
			if SfdcParamsFileErr != nil {
				Fail(SfdcParamsFileErr.Error())
			}

			SnapshotID := `--snapshot-id=testString`
			Environment := `--environment=kVMware`
			KubernetesParams := `--kubernetes-params=@tempdir/kubernetes-params.json`
			OracleParams := `--oracle-params=@tempdir/oracle-params.json`
			SfdcParams := `--sfdc-params=@tempdir/sfdc-params.json`

			argsWithFiles := []string{
				SnapshotID,
				Environment,
				KubernetesParams,
				OracleParams,
				SfdcParams,
			}
			command.SetArgs(argsWithFiles)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for ConstructMetaInfo", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewConstructMetaInfoCommandRunner(negativeFakeUtils, ConstructMetaInfoErrorSender{})
			command := backuprecoveryv1.GetConstructMetaInfoCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("CreateDownloadFilesAndFoldersRecovery", func() {
		// put together mock arguments
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		Name := `--name=create-download-files-and-folders-recovery`
		Object := `--object={"snapshotId": "snapshotId", "pointInTimeUsecs": 26, "protectionGroupId": "protectionGroupId", "protectionGroupName": "protectionGroupName", "recoverFromStandby": true}`
		FilesAndFolders := `--files-and-folders=[{"absolutePath": "~/home/dir1", "isDirectory": true}]`
		Documents := `--documents=[{"isDirectory": true, "itemId": "item1"}]`
		ParentRecoveryID := `--parent-recovery-id=parentRecoveryId`
		GlacierRetrievalType := `--glacier-retrieval-type=kStandard`

		args := []string{
			XIBMTenantID,
			Name,
			Object,
			FilesAndFolders,
			Documents,
			ParentRecoveryID,
			GlacierRetrievalType,
		}

		It("Puts together CreateDownloadFilesAndFoldersRecovery options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewCreateDownloadFilesAndFoldersRecoveryCommandRunner(positiveFakeUtils, CreateDownloadFilesAndFoldersRecoveryMockSender{})
			command := backuprecoveryv1.GetCreateDownloadFilesAndFoldersRecoveryCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Reads JSON strings from a file when argument starts with @ symbol", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewCreateDownloadFilesAndFoldersRecoveryCommandRunner(positiveFakeUtils, CreateDownloadFilesAndFoldersRecoveryMockSender{})
			command := backuprecoveryv1.GetCreateDownloadFilesAndFoldersRecoveryCommand(runner)

			// Set up files for all arguments that support reading a JSON string from a file.
			defer GinkgoRecover()
			ObjectContents := []byte(`{"snapshotId": "snapshotId", "pointInTimeUsecs": 26, "protectionGroupId": "protectionGroupId", "protectionGroupName": "protectionGroupName", "recoverFromStandby": true}`)
			ObjectFileErr := os.WriteFile("tempdir/object.json", ObjectContents, 0644)
			if ObjectFileErr != nil {
				Fail(ObjectFileErr.Error())
			}
			FilesAndFoldersContents := []byte(`[{"absolutePath": "~/home/dir1", "isDirectory": true}]`)
			FilesAndFoldersFileErr := os.WriteFile("tempdir/files-and-folders.json", FilesAndFoldersContents, 0644)
			if FilesAndFoldersFileErr != nil {
				Fail(FilesAndFoldersFileErr.Error())
			}
			DocumentsContents := []byte(`[{"isDirectory": true, "itemId": "item1"}]`)
			DocumentsFileErr := os.WriteFile("tempdir/documents.json", DocumentsContents, 0644)
			if DocumentsFileErr != nil {
				Fail(DocumentsFileErr.Error())
			}

			XIBMTenantID := `--xibm-tenant-id=tenantId`
			Name := `--name=create-download-files-and-folders-recovery`
			Object := `--object=@tempdir/object.json`
			FilesAndFolders := `--files-and-folders=@tempdir/files-and-folders.json`
			Documents := `--documents=@tempdir/documents.json`
			ParentRecoveryID := `--parent-recovery-id=parentRecoveryId`
			GlacierRetrievalType := `--glacier-retrieval-type=kStandard`

			argsWithFiles := []string{
				XIBMTenantID,
				Name,
				Object,
				FilesAndFolders,
				Documents,
				ParentRecoveryID,
				GlacierRetrievalType,
			}
			command.SetArgs(argsWithFiles)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for CreateDownloadFilesAndFoldersRecovery", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewCreateDownloadFilesAndFoldersRecoveryCommandRunner(negativeFakeUtils, CreateDownloadFilesAndFoldersRecoveryErrorSender{})
			command := backuprecoveryv1.GetCreateDownloadFilesAndFoldersRecoveryCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("GetRestorePointsInTimeRange", func() {
		// put together mock arguments
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		EndTimeUsecs := `--end-time-usecs=45`
		Environment := `--environment=kVMware`
		ProtectionGroupIds := `--protection-group-ids=protectionGroupId1`
		StartTimeUsecs := `--start-time-usecs=15`
		SourceID := `--source-id=26`

		args := []string{
			XIBMTenantID,
			EndTimeUsecs,
			Environment,
			ProtectionGroupIds,
			StartTimeUsecs,
			SourceID,
		}

		It("Puts together GetRestorePointsInTimeRange options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetRestorePointsInTimeRangeCommandRunner(positiveFakeUtils, GetRestorePointsInTimeRangeMockSender{})
			command := backuprecoveryv1.GetGetRestorePointsInTimeRangeCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for GetRestorePointsInTimeRange", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetRestorePointsInTimeRangeCommandRunner(negativeFakeUtils, GetRestorePointsInTimeRangeErrorSender{})
			command := backuprecoveryv1.GetGetRestorePointsInTimeRangeCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("DownloadIndexedFile", func() {
		// put together mock arguments
		SnapshotsID := `--snapshots-id=snapshotId1`
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		FilePath := `--file-path=~/home/downloadFile`
		NvramFile := `--nvram-file=true`
		RetryAttempt := `--retry-attempt=26`
		StartOffset := `--start-offset=26`
		Length := `--length=26`

		args := []string{
			SnapshotsID,
			XIBMTenantID,
			FilePath,
			NvramFile,
			RetryAttempt,
			StartOffset,
			Length,
		}

		It("Puts together DownloadIndexedFile options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewDownloadIndexedFileCommandRunner(positiveFakeUtils, DownloadIndexedFileMockSender{})
			command := backuprecoveryv1.GetDownloadIndexedFileCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for DownloadIndexedFile", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewDownloadIndexedFileCommandRunner(negativeFakeUtils, DownloadIndexedFileErrorSender{})
			command := backuprecoveryv1.GetDownloadIndexedFileCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("GetBatchVaultRecoveryScanStatus", func() {
		// put together mock arguments
		CloudType := `--cloud-type=ibm`
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		VaultIds := `--vault-ids=26,27`

		args := []string{
			CloudType,
			XIBMTenantID,
			VaultIds,
		}

		It("Puts together GetBatchVaultRecoveryScanStatus options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetBatchVaultRecoveryScanStatusCommandRunner(positiveFakeUtils, GetBatchVaultRecoveryScanStatusMockSender{})
			command := backuprecoveryv1.GetGetBatchVaultRecoveryScanStatusCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for GetBatchVaultRecoveryScanStatus", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetBatchVaultRecoveryScanStatusCommandRunner(negativeFakeUtils, GetBatchVaultRecoveryScanStatusErrorSender{})
			command := backuprecoveryv1.GetGetBatchVaultRecoveryScanStatusCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("VaultRecoveryScan", func() {
		// put together mock arguments
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		CloudType := `--cloud-type=ibm`
		RecoveryScanRequestParams := `--recovery-scan-request-params={"vaultId": 26}`

		args := []string{
			XIBMTenantID,
			CloudType,
			RecoveryScanRequestParams,
		}

		It("Puts together VaultRecoveryScan options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewVaultRecoveryScanCommandRunner(positiveFakeUtils, VaultRecoveryScanMockSender{})
			command := backuprecoveryv1.GetVaultRecoveryScanCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Reads JSON strings from a file when argument starts with @ symbol", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewVaultRecoveryScanCommandRunner(positiveFakeUtils, VaultRecoveryScanMockSender{})
			command := backuprecoveryv1.GetVaultRecoveryScanCommand(runner)

			// Set up files for all arguments that support reading a JSON string from a file.
			defer GinkgoRecover()
			RecoveryScanRequestParamsContents := []byte(`{"vaultId": 26}`)
			RecoveryScanRequestParamsFileErr := os.WriteFile("tempdir/recovery-scan-request-params.json", RecoveryScanRequestParamsContents, 0644)
			if RecoveryScanRequestParamsFileErr != nil {
				Fail(RecoveryScanRequestParamsFileErr.Error())
			}

			XIBMTenantID := `--xibm-tenant-id=tenantId`
			CloudType := `--cloud-type=ibm`
			RecoveryScanRequestParams := `--recovery-scan-request-params=@tempdir/recovery-scan-request-params.json`

			argsWithFiles := []string{
				XIBMTenantID,
				CloudType,
				RecoveryScanRequestParams,
			}
			command.SetArgs(argsWithFiles)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for VaultRecoveryScan", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewVaultRecoveryScanCommandRunner(negativeFakeUtils, VaultRecoveryScanErrorSender{})
			command := backuprecoveryv1.GetVaultRecoveryScanCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("SearchIndexedObjects", func() {
		// put together mock arguments
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		ObjectType := `--object-type=Emails`
		ProtectionGroupIds := `--protection-group-ids=protectionGroupId1`
		StorageDomainIds := `--storage-domain-ids=26,27`
		TenantID := `--tenant-id=tenantId`
		IncludeTenants := `--include-tenants=false`
		Tags := `--tags=123:456:ABC-123,123:456:ABC-456`
		SnapshotTags := `--snapshot-tags=123:456:DEF-123,123:456:DEF-456`
		MustHaveTagIds := `--must-have-tag-ids=123:456:ABC-123`
		MightHaveTagIds := `--might-have-tag-ids=123:456:ABC-456`
		MustHaveSnapshotTagIds := `--must-have-snapshot-tag-ids=123:456:DEF-123`
		MightHaveSnapshotTagIds := `--might-have-snapshot-tag-ids=123:456:DEF-456`
		PaginationCookie := `--pagination-cookie=paginationCookie`
		Count := `--count=38`
		UseCachedData := `--use-cached-data=true`
		CassandraParams := `--cassandra-params={"cassandraObjectTypes": ["CassandraKeyspaces","CassandraTables"], "searchString": "searchString", "sourceIds": [26,27]}`
		CouchbaseParams := `--couchbase-params={"couchbaseObjectTypes": ["CouchbaseBuckets"], "searchString": "searchString", "sourceIds": [26,27]}`
		EmailParams := `--email-params={"attendeesAddresses": ["attendee1@domain.com"], "bccRecipientAddresses": ["bccrecipient@domain.com"], "ccRecipientAddresses": ["ccrecipient@domain.com"], "createdEndTimeSecs": 26, "createdStartTimeSecs": 26, "dueDateEndTimeSecs": 26, "dueDateStartTimeSecs": 26, "emailAddress": "email@domain.com", "emailSubject": "Email Subject", "firstName": "First Name", "folderNames": ["folder1"], "hasAttachment": true, "lastModifiedEndTimeSecs": 26, "lastModifiedStartTimeSecs": 26, "lastName": "Last Name", "middleName": "Middle Name", "organizerAddress": "organizer@domain.com", "receivedEndTimeSecs": 26, "receivedStartTimeSecs": 26, "recipientAddresses": ["recipient@domain.com"], "senderAddress": "sender@domain.com", "sourceEnvironment": "kO365", "taskStatusTypes": ["NotStarted","InProgress","Completed","WaitingOnOthers","Deferred"], "types": ["Email","Folder","Calendar","Contact","Task","Note"], "o365Params": {"domainIds": [26,27], "mailboxIds": [26,27]}}`
		ExchangeParams := `--exchange-params={"searchString": "searchString"}`
		FileParams := `--file-params={"searchString": "searchString", "types": ["File","Directory","Symlink"], "sourceEnvironments": ["kVMware","kHyperV","kSQL","kView","kRemoteAdapter","kPhysical","kPhysicalFiles","kPure","kIbmFlashSystem","kAzure","kNetapp","kGenericNas","kAcropolis","kIsilon","kGPFS","kKVM","kAWS","kExchange","kOracle","kGCP","kFlashBlade","kO365","kHyperFlex","kKubernetes","kElastifile","kSAPHANA","kDB2","kUDA","kSfdc"], "sourceIds": [26,27], "objectIds": [26,27]}`
		HbaseParams := `--hbase-params={"hbaseObjectTypes": ["HbaseNamespaces","HbaseTables"], "searchString": "searchString", "sourceIds": [26,27]}`
		HdfsParams := `--hdfs-params={"hdfsTypes": ["HDFSFolders","HDFSFiles"], "searchString": "searchString", "sourceIds": [26,27]}`
		HiveParams := `--hive-params={"hiveObjectTypes": ["HiveDatabases","HiveTables","HivePartitions"], "searchString": "searchString", "sourceIds": [26,27]}`
		MongodbParams := `--mongodb-params={"mongoDBObjectTypes": ["MongoDatabases","MongoCollections"], "searchString": "searchString", "sourceIds": [26,27]}`
		MsGroupsParams := `--ms-groups-params={"mailboxParams": {"attendeesAddresses": ["attendee1@domain.com"], "bccRecipientAddresses": ["bccrecipient@domain.com"], "ccRecipientAddresses": ["ccrecipient@domain.com"], "createdEndTimeSecs": 26, "createdStartTimeSecs": 26, "dueDateEndTimeSecs": 26, "dueDateStartTimeSecs": 26, "emailAddress": "email@domain.com", "emailSubject": "Email Subject", "firstName": "First Name", "folderNames": ["folder1"], "hasAttachment": true, "lastModifiedEndTimeSecs": 26, "lastModifiedStartTimeSecs": 26, "lastName": "Last Name", "middleName": "Middle Name", "organizerAddress": "organizer@domain.com", "receivedEndTimeSecs": 26, "receivedStartTimeSecs": 26, "recipientAddresses": ["recipient@domain.com"], "senderAddress": "sender@domain.com", "sourceEnvironment": "kO365", "taskStatusTypes": ["NotStarted","InProgress","Completed","WaitingOnOthers","Deferred"], "types": ["Email","Folder","Calendar","Contact","Task","Note"]}, "o365Params": {"domainIds": [26,27], "groupIds": [26,27], "siteIds": [26,27], "teamsIds": [26,27], "userIds": [26,27]}, "siteParams": {"categoryTypes": ["Document","Excel","Powerpoint","Image","OneNote"], "creationEndTimeSecs": 26, "creationStartTimeSecs": 26, "includeFiles": true, "includeFolders": true, "o365Params": {"domainIds": [26,27], "groupIds": [26,27], "siteIds": [26,27], "teamsIds": [26,27], "userIds": [26,27]}, "ownerNames": ["ownerName1"], "searchString": "searchString", "sizeBytesLowerLimit": 26, "sizeBytesUpperLimit": 26}}`
		MsTeamsParams := `--ms-teams-params={"categoryTypes": ["Document","Excel","Powerpoint","Image","OneNote"], "channelNames": ["channelName1"], "channelParams": {"channelEmail": "channel@domain.com", "channelId": "channelId", "channelName": "channelName", "includePrivateChannels": true, "includePublicChannels": true}, "creationEndTimeSecs": 26, "creationStartTimeSecs": 26, "o365Params": {"domainIds": [26,27], "groupIds": [26,27], "siteIds": [26,27], "teamsIds": [26,27], "userIds": [26,27]}, "ownerNames": ["ownerName1"], "searchString": "searchString", "sizeBytesLowerLimit": 26, "sizeBytesUpperLimit": 26, "types": ["Channel","Chat","Conversation","File","Folder"]}`
		OneDriveParams := `--one-drive-params={"categoryTypes": ["Document","Excel","Powerpoint","Image","OneNote"], "creationEndTimeSecs": 26, "creationStartTimeSecs": 26, "includeFiles": true, "includeFolders": true, "o365Params": {"domainIds": [26,27], "groupIds": [26,27], "siteIds": [26,27], "teamsIds": [26,27], "userIds": [26,27]}, "ownerNames": ["ownerName1"], "searchString": "searchString", "sizeBytesLowerLimit": 26, "sizeBytesUpperLimit": 26}`
		PublicFolderParams := `--public-folder-params={"searchString": "searchString", "types": ["Calendar","Contact","Post","Folder","Task","Journal","Note"], "hasAttachment": true, "senderAddress": "sender@domain.com", "recipientAddresses": ["recipient@domain.com"], "ccRecipientAddresses": ["ccrecipient@domain.com"], "bccRecipientAddresses": ["bccrecipient@domain.com"], "receivedStartTimeSecs": 26, "receivedEndTimeSecs": 26}`
		SfdcParams := `--sfdc-params={"mutationTypes": ["All","Added","Removed","Changed"], "objectName": "objectName", "queryString": "queryString", "snapshotId": "snapshotId"}`
		SharepointParams := `--sharepoint-params={"categoryTypes": ["Document","Excel","Powerpoint","Image","OneNote"], "creationEndTimeSecs": 26, "creationStartTimeSecs": 26, "includeFiles": true, "includeFolders": true, "o365Params": {"domainIds": [26,27], "groupIds": [26,27], "siteIds": [26,27], "teamsIds": [26,27], "userIds": [26,27]}, "ownerNames": ["ownerName1"], "searchString": "searchString", "sizeBytesLowerLimit": 26, "sizeBytesUpperLimit": 26}`
		UdaParams := `--uda-params={"searchString": "searchString", "sourceIds": [26,27]}`

		args := []string{
			XIBMTenantID,
			ObjectType,
			ProtectionGroupIds,
			StorageDomainIds,
			TenantID,
			IncludeTenants,
			Tags,
			SnapshotTags,
			MustHaveTagIds,
			MightHaveTagIds,
			MustHaveSnapshotTagIds,
			MightHaveSnapshotTagIds,
			PaginationCookie,
			Count,
			UseCachedData,
			CassandraParams,
			CouchbaseParams,
			EmailParams,
			ExchangeParams,
			FileParams,
			HbaseParams,
			HdfsParams,
			HiveParams,
			MongodbParams,
			MsGroupsParams,
			MsTeamsParams,
			OneDriveParams,
			PublicFolderParams,
			SfdcParams,
			SharepointParams,
			UdaParams,
		}

		It("Puts together SearchIndexedObjects options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewSearchIndexedObjectsCommandRunner(positiveFakeUtils, SearchIndexedObjectsMockSender{})
			command := backuprecoveryv1.GetSearchIndexedObjectsCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Reads JSON strings from a file when argument starts with @ symbol", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewSearchIndexedObjectsCommandRunner(positiveFakeUtils, SearchIndexedObjectsMockSender{})
			command := backuprecoveryv1.GetSearchIndexedObjectsCommand(runner)

			// Set up files for all arguments that support reading a JSON string from a file.
			defer GinkgoRecover()
			CassandraParamsContents := []byte(`{"cassandraObjectTypes": ["CassandraKeyspaces","CassandraTables"], "searchString": "searchString", "sourceIds": [26,27]}`)
			CassandraParamsFileErr := os.WriteFile("tempdir/cassandra-params.json", CassandraParamsContents, 0644)
			if CassandraParamsFileErr != nil {
				Fail(CassandraParamsFileErr.Error())
			}
			CouchbaseParamsContents := []byte(`{"couchbaseObjectTypes": ["CouchbaseBuckets"], "searchString": "searchString", "sourceIds": [26,27]}`)
			CouchbaseParamsFileErr := os.WriteFile("tempdir/couchbase-params.json", CouchbaseParamsContents, 0644)
			if CouchbaseParamsFileErr != nil {
				Fail(CouchbaseParamsFileErr.Error())
			}
			EmailParamsContents := []byte(`{"attendeesAddresses": ["attendee1@domain.com"], "bccRecipientAddresses": ["bccrecipient@domain.com"], "ccRecipientAddresses": ["ccrecipient@domain.com"], "createdEndTimeSecs": 26, "createdStartTimeSecs": 26, "dueDateEndTimeSecs": 26, "dueDateStartTimeSecs": 26, "emailAddress": "email@domain.com", "emailSubject": "Email Subject", "firstName": "First Name", "folderNames": ["folder1"], "hasAttachment": true, "lastModifiedEndTimeSecs": 26, "lastModifiedStartTimeSecs": 26, "lastName": "Last Name", "middleName": "Middle Name", "organizerAddress": "organizer@domain.com", "receivedEndTimeSecs": 26, "receivedStartTimeSecs": 26, "recipientAddresses": ["recipient@domain.com"], "senderAddress": "sender@domain.com", "sourceEnvironment": "kO365", "taskStatusTypes": ["NotStarted","InProgress","Completed","WaitingOnOthers","Deferred"], "types": ["Email","Folder","Calendar","Contact","Task","Note"], "o365Params": {"domainIds": [26,27], "mailboxIds": [26,27]}}`)
			EmailParamsFileErr := os.WriteFile("tempdir/email-params.json", EmailParamsContents, 0644)
			if EmailParamsFileErr != nil {
				Fail(EmailParamsFileErr.Error())
			}
			ExchangeParamsContents := []byte(`{"searchString": "searchString"}`)
			ExchangeParamsFileErr := os.WriteFile("tempdir/exchange-params.json", ExchangeParamsContents, 0644)
			if ExchangeParamsFileErr != nil {
				Fail(ExchangeParamsFileErr.Error())
			}
			FileParamsContents := []byte(`{"searchString": "searchString", "types": ["File","Directory","Symlink"], "sourceEnvironments": ["kVMware","kHyperV","kSQL","kView","kRemoteAdapter","kPhysical","kPhysicalFiles","kPure","kIbmFlashSystem","kAzure","kNetapp","kGenericNas","kAcropolis","kIsilon","kGPFS","kKVM","kAWS","kExchange","kOracle","kGCP","kFlashBlade","kO365","kHyperFlex","kKubernetes","kElastifile","kSAPHANA","kDB2","kUDA","kSfdc"], "sourceIds": [26,27], "objectIds": [26,27]}`)
			FileParamsFileErr := os.WriteFile("tempdir/file-params.json", FileParamsContents, 0644)
			if FileParamsFileErr != nil {
				Fail(FileParamsFileErr.Error())
			}
			HbaseParamsContents := []byte(`{"hbaseObjectTypes": ["HbaseNamespaces","HbaseTables"], "searchString": "searchString", "sourceIds": [26,27]}`)
			HbaseParamsFileErr := os.WriteFile("tempdir/hbase-params.json", HbaseParamsContents, 0644)
			if HbaseParamsFileErr != nil {
				Fail(HbaseParamsFileErr.Error())
			}
			HdfsParamsContents := []byte(`{"hdfsTypes": ["HDFSFolders","HDFSFiles"], "searchString": "searchString", "sourceIds": [26,27]}`)
			HdfsParamsFileErr := os.WriteFile("tempdir/hdfs-params.json", HdfsParamsContents, 0644)
			if HdfsParamsFileErr != nil {
				Fail(HdfsParamsFileErr.Error())
			}
			HiveParamsContents := []byte(`{"hiveObjectTypes": ["HiveDatabases","HiveTables","HivePartitions"], "searchString": "searchString", "sourceIds": [26,27]}`)
			HiveParamsFileErr := os.WriteFile("tempdir/hive-params.json", HiveParamsContents, 0644)
			if HiveParamsFileErr != nil {
				Fail(HiveParamsFileErr.Error())
			}
			MongodbParamsContents := []byte(`{"mongoDBObjectTypes": ["MongoDatabases","MongoCollections"], "searchString": "searchString", "sourceIds": [26,27]}`)
			MongodbParamsFileErr := os.WriteFile("tempdir/mongodb-params.json", MongodbParamsContents, 0644)
			if MongodbParamsFileErr != nil {
				Fail(MongodbParamsFileErr.Error())
			}
			MsGroupsParamsContents := []byte(`{"mailboxParams": {"attendeesAddresses": ["attendee1@domain.com"], "bccRecipientAddresses": ["bccrecipient@domain.com"], "ccRecipientAddresses": ["ccrecipient@domain.com"], "createdEndTimeSecs": 26, "createdStartTimeSecs": 26, "dueDateEndTimeSecs": 26, "dueDateStartTimeSecs": 26, "emailAddress": "email@domain.com", "emailSubject": "Email Subject", "firstName": "First Name", "folderNames": ["folder1"], "hasAttachment": true, "lastModifiedEndTimeSecs": 26, "lastModifiedStartTimeSecs": 26, "lastName": "Last Name", "middleName": "Middle Name", "organizerAddress": "organizer@domain.com", "receivedEndTimeSecs": 26, "receivedStartTimeSecs": 26, "recipientAddresses": ["recipient@domain.com"], "senderAddress": "sender@domain.com", "sourceEnvironment": "kO365", "taskStatusTypes": ["NotStarted","InProgress","Completed","WaitingOnOthers","Deferred"], "types": ["Email","Folder","Calendar","Contact","Task","Note"]}, "o365Params": {"domainIds": [26,27], "groupIds": [26,27], "siteIds": [26,27], "teamsIds": [26,27], "userIds": [26,27]}, "siteParams": {"categoryTypes": ["Document","Excel","Powerpoint","Image","OneNote"], "creationEndTimeSecs": 26, "creationStartTimeSecs": 26, "includeFiles": true, "includeFolders": true, "o365Params": {"domainIds": [26,27], "groupIds": [26,27], "siteIds": [26,27], "teamsIds": [26,27], "userIds": [26,27]}, "ownerNames": ["ownerName1"], "searchString": "searchString", "sizeBytesLowerLimit": 26, "sizeBytesUpperLimit": 26}}`)
			MsGroupsParamsFileErr := os.WriteFile("tempdir/ms-groups-params.json", MsGroupsParamsContents, 0644)
			if MsGroupsParamsFileErr != nil {
				Fail(MsGroupsParamsFileErr.Error())
			}
			MsTeamsParamsContents := []byte(`{"categoryTypes": ["Document","Excel","Powerpoint","Image","OneNote"], "channelNames": ["channelName1"], "channelParams": {"channelEmail": "channel@domain.com", "channelId": "channelId", "channelName": "channelName", "includePrivateChannels": true, "includePublicChannels": true}, "creationEndTimeSecs": 26, "creationStartTimeSecs": 26, "o365Params": {"domainIds": [26,27], "groupIds": [26,27], "siteIds": [26,27], "teamsIds": [26,27], "userIds": [26,27]}, "ownerNames": ["ownerName1"], "searchString": "searchString", "sizeBytesLowerLimit": 26, "sizeBytesUpperLimit": 26, "types": ["Channel","Chat","Conversation","File","Folder"]}`)
			MsTeamsParamsFileErr := os.WriteFile("tempdir/ms-teams-params.json", MsTeamsParamsContents, 0644)
			if MsTeamsParamsFileErr != nil {
				Fail(MsTeamsParamsFileErr.Error())
			}
			OneDriveParamsContents := []byte(`{"categoryTypes": ["Document","Excel","Powerpoint","Image","OneNote"], "creationEndTimeSecs": 26, "creationStartTimeSecs": 26, "includeFiles": true, "includeFolders": true, "o365Params": {"domainIds": [26,27], "groupIds": [26,27], "siteIds": [26,27], "teamsIds": [26,27], "userIds": [26,27]}, "ownerNames": ["ownerName1"], "searchString": "searchString", "sizeBytesLowerLimit": 26, "sizeBytesUpperLimit": 26}`)
			OneDriveParamsFileErr := os.WriteFile("tempdir/one-drive-params.json", OneDriveParamsContents, 0644)
			if OneDriveParamsFileErr != nil {
				Fail(OneDriveParamsFileErr.Error())
			}
			PublicFolderParamsContents := []byte(`{"searchString": "searchString", "types": ["Calendar","Contact","Post","Folder","Task","Journal","Note"], "hasAttachment": true, "senderAddress": "sender@domain.com", "recipientAddresses": ["recipient@domain.com"], "ccRecipientAddresses": ["ccrecipient@domain.com"], "bccRecipientAddresses": ["bccrecipient@domain.com"], "receivedStartTimeSecs": 26, "receivedEndTimeSecs": 26}`)
			PublicFolderParamsFileErr := os.WriteFile("tempdir/public-folder-params.json", PublicFolderParamsContents, 0644)
			if PublicFolderParamsFileErr != nil {
				Fail(PublicFolderParamsFileErr.Error())
			}
			SfdcParamsContents := []byte(`{"mutationTypes": ["All","Added","Removed","Changed"], "objectName": "objectName", "queryString": "queryString", "snapshotId": "snapshotId"}`)
			SfdcParamsFileErr := os.WriteFile("tempdir/sfdc-params.json", SfdcParamsContents, 0644)
			if SfdcParamsFileErr != nil {
				Fail(SfdcParamsFileErr.Error())
			}
			SharepointParamsContents := []byte(`{"categoryTypes": ["Document","Excel","Powerpoint","Image","OneNote"], "creationEndTimeSecs": 26, "creationStartTimeSecs": 26, "includeFiles": true, "includeFolders": true, "o365Params": {"domainIds": [26,27], "groupIds": [26,27], "siteIds": [26,27], "teamsIds": [26,27], "userIds": [26,27]}, "ownerNames": ["ownerName1"], "searchString": "searchString", "sizeBytesLowerLimit": 26, "sizeBytesUpperLimit": 26}`)
			SharepointParamsFileErr := os.WriteFile("tempdir/sharepoint-params.json", SharepointParamsContents, 0644)
			if SharepointParamsFileErr != nil {
				Fail(SharepointParamsFileErr.Error())
			}
			UdaParamsContents := []byte(`{"searchString": "searchString", "sourceIds": [26,27]}`)
			UdaParamsFileErr := os.WriteFile("tempdir/uda-params.json", UdaParamsContents, 0644)
			if UdaParamsFileErr != nil {
				Fail(UdaParamsFileErr.Error())
			}

			XIBMTenantID := `--xibm-tenant-id=tenantId`
			ObjectType := `--object-type=Emails`
			ProtectionGroupIds := `--protection-group-ids=protectionGroupId1`
			StorageDomainIds := `--storage-domain-ids=26,27`
			TenantID := `--tenant-id=tenantId`
			IncludeTenants := `--include-tenants=false`
			Tags := `--tags=123:456:ABC-123,123:456:ABC-456`
			SnapshotTags := `--snapshot-tags=123:456:DEF-123,123:456:DEF-456`
			MustHaveTagIds := `--must-have-tag-ids=123:456:ABC-123`
			MightHaveTagIds := `--might-have-tag-ids=123:456:ABC-456`
			MustHaveSnapshotTagIds := `--must-have-snapshot-tag-ids=123:456:DEF-123`
			MightHaveSnapshotTagIds := `--might-have-snapshot-tag-ids=123:456:DEF-456`
			PaginationCookie := `--pagination-cookie=paginationCookie`
			Count := `--count=38`
			UseCachedData := `--use-cached-data=true`
			CassandraParams := `--cassandra-params=@tempdir/cassandra-params.json`
			CouchbaseParams := `--couchbase-params=@tempdir/couchbase-params.json`
			EmailParams := `--email-params=@tempdir/email-params.json`
			ExchangeParams := `--exchange-params=@tempdir/exchange-params.json`
			FileParams := `--file-params=@tempdir/file-params.json`
			HbaseParams := `--hbase-params=@tempdir/hbase-params.json`
			HdfsParams := `--hdfs-params=@tempdir/hdfs-params.json`
			HiveParams := `--hive-params=@tempdir/hive-params.json`
			MongodbParams := `--mongodb-params=@tempdir/mongodb-params.json`
			MsGroupsParams := `--ms-groups-params=@tempdir/ms-groups-params.json`
			MsTeamsParams := `--ms-teams-params=@tempdir/ms-teams-params.json`
			OneDriveParams := `--one-drive-params=@tempdir/one-drive-params.json`
			PublicFolderParams := `--public-folder-params=@tempdir/public-folder-params.json`
			SfdcParams := `--sfdc-params=@tempdir/sfdc-params.json`
			SharepointParams := `--sharepoint-params=@tempdir/sharepoint-params.json`
			UdaParams := `--uda-params=@tempdir/uda-params.json`

			argsWithFiles := []string{
				XIBMTenantID,
				ObjectType,
				ProtectionGroupIds,
				StorageDomainIds,
				TenantID,
				IncludeTenants,
				Tags,
				SnapshotTags,
				MustHaveTagIds,
				MightHaveTagIds,
				MustHaveSnapshotTagIds,
				MightHaveSnapshotTagIds,
				PaginationCookie,
				Count,
				UseCachedData,
				CassandraParams,
				CouchbaseParams,
				EmailParams,
				ExchangeParams,
				FileParams,
				HbaseParams,
				HdfsParams,
				HiveParams,
				MongodbParams,
				MsGroupsParams,
				MsTeamsParams,
				OneDriveParams,
				PublicFolderParams,
				SfdcParams,
				SharepointParams,
				UdaParams,
			}
			command.SetArgs(argsWithFiles)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for SearchIndexedObjects", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewSearchIndexedObjectsCommandRunner(negativeFakeUtils, SearchIndexedObjectsErrorSender{})
			command := backuprecoveryv1.GetSearchIndexedObjectsCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("SearchObjects", func() {
		// put together mock arguments
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		RequestInitiatorType := `--request-initiator-type=UIUser`
		SearchString := `--search-string=searchString`
		Environments := `--environments=kPhysical,kSQL,kKubernetes,kOracle,kSAPHANA,kDB2`
		ProtectionTypes := `--protection-types=kAgent,kNative,kSnapshotManager,kRDSSnapshotManager,kAuroraSnapshotManager,kAwsS3,kAwsRDSPostgresBackup,kAwsAuroraPostgres,kAwsRDSPostgres,kAzureSQL,kFile,kVolume`
		ProtectionGroupIds := `--protection-group-ids=protectionGroupId1`
		ObjectIds := `--object-ids=26,27`
		OsTypes := `--os-types=kLinux,kWindows`
		SourceIds := `--source-ids=26,27`
		SourceUUIDs := `--source-uuids=sourceUuid1`
		IsProtected := `--is-protected=true`
		IsDeleted := `--is-deleted=true`
		LastRunStatusList := `--last-run-status-list=Accepted,Running,Canceled,Canceling,Failed,Missed,Succeeded,SucceededWithWarning,OnHold,Finalizing,Skipped,LegalHold`
		ClusterIdentifiers := `--cluster-identifiers=clusterIdentifier1`
		IncludeDeletedObjects := `--include-deleted-objects=true`
		PaginationCookie := `--pagination-cookie=paginationCookie`
		Count := `--count=38`
		MustHaveTagIds := `--must-have-tag-ids=123:456:ABC-123`
		MightHaveTagIds := `--might-have-tag-ids=123:456:ABC-456`
		MustHaveSnapshotTagIds := `--must-have-snapshot-tag-ids=123:456:DEF-123`
		MightHaveSnapshotTagIds := `--might-have-snapshot-tag-ids=123:456:DEF-456`
		TagSearchName := `--tag-search-name=tagName`
		TagNames := `--tag-names=tag1`
		TagTypes := `--tag-types=System,Custom,ThirdParty`
		TagCategories := `--tag-categories=Security`
		TagSubCategories := `--tag-sub-categories=Classification,Threats,Anomalies,Dspm`
		IncludeHeliosTagInfoForObjects := `--include-helios-tag-info-for-objects=true`
		ExternalFilters := `--external-filters=filter1`

		args := []string{
			XIBMTenantID,
			RequestInitiatorType,
			SearchString,
			Environments,
			ProtectionTypes,
			ProtectionGroupIds,
			ObjectIds,
			OsTypes,
			SourceIds,
			SourceUUIDs,
			IsProtected,
			IsDeleted,
			LastRunStatusList,
			ClusterIdentifiers,
			IncludeDeletedObjects,
			PaginationCookie,
			Count,
			MustHaveTagIds,
			MightHaveTagIds,
			MustHaveSnapshotTagIds,
			MightHaveSnapshotTagIds,
			TagSearchName,
			TagNames,
			TagTypes,
			TagCategories,
			TagSubCategories,
			IncludeHeliosTagInfoForObjects,
			ExternalFilters,
		}

		It("Puts together SearchObjects options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewSearchObjectsCommandRunner(positiveFakeUtils, SearchObjectsMockSender{})
			command := backuprecoveryv1.GetSearchObjectsCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for SearchObjects", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewSearchObjectsCommandRunner(negativeFakeUtils, SearchObjectsErrorSender{})
			command := backuprecoveryv1.GetSearchObjectsCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("SearchProtectedObjects", func() {
		// put together mock arguments
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		RequestInitiatorType := `--request-initiator-type=UIUser`
		SearchString := `--search-string=searchString`
		Environments := `--environments=kPhysical,kSQL,kKubernetes,kOracle,kSAPHANA,kDB2`
		SnapshotActions := `--snapshot-actions=RecoverVMs,RecoverFiles,InstantVolumeMount,RecoverVmDisks,MountVolumes,RecoverVApps,RecoverRDS,RecoverAurora,RecoverS3Buckets,RecoverApps,RecoverNasVolume,RecoverPhysicalVolumes,RecoverSystem,RecoverSanVolumes,RecoverNamespaces,RecoverObjects,DownloadFilesAndFolders,RecoverPublicFolders,RecoverVAppTemplates,RecoverMailbox,RecoverOneDrive,RecoverMsTeam,RecoverMsGroup,RecoverSharePoint,ConvertToPst,RecoverSfdcRecords,RecoverAzureSQL,DownloadChats,RecoverRDSPostgres,RecoverMailboxCSM,RecoverOneDriveCSM,RecoverSharePointCSM`
		ObjectActionKey := `--object-action-key=kPhysical`
		ProtectionGroupIds := `--protection-group-ids=protectionGroupId1`
		ObjectIds := `--object-ids=26,27`
		SubResultSize := `--sub-result-size=38`
		FilterSnapshotFromUsecs := `--filter-snapshot-from-usecs=26`
		FilterSnapshotToUsecs := `--filter-snapshot-to-usecs=26`
		OsTypes := `--os-types=kLinux,kWindows`
		SourceIds := `--source-ids=26,27`
		RunInstanceIds := `--run-instance-ids=26,27`
		CdpProtectedOnly := `--cdp-protected-only=true`
		UseCachedData := `--use-cached-data=true`

		args := []string{
			XIBMTenantID,
			RequestInitiatorType,
			SearchString,
			Environments,
			SnapshotActions,
			ObjectActionKey,
			ProtectionGroupIds,
			ObjectIds,
			SubResultSize,
			FilterSnapshotFromUsecs,
			FilterSnapshotToUsecs,
			OsTypes,
			SourceIds,
			RunInstanceIds,
			CdpProtectedOnly,
			UseCachedData,
		}

		It("Puts together SearchProtectedObjects options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewSearchProtectedObjectsCommandRunner(positiveFakeUtils, SearchProtectedObjectsMockSender{})
			command := backuprecoveryv1.GetSearchProtectedObjectsCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for SearchProtectedObjects", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewSearchProtectedObjectsCommandRunner(negativeFakeUtils, SearchProtectedObjectsErrorSender{})
			command := backuprecoveryv1.GetSearchProtectedObjectsCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("PerformKubernetesComponentUpgradeAction", func() {
		// put together mock arguments
		SourceID := `--source-id=26`
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		Action := `--action=Approve`

		args := []string{
			SourceID,
			XIBMTenantID,
			Action,
		}

		It("Puts together PerformKubernetesComponentUpgradeAction options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewPerformKubernetesComponentUpgradeActionCommandRunner(positiveFakeUtils, PerformKubernetesComponentUpgradeActionMockSender{})
			command := backuprecoveryv1.GetPerformKubernetesComponentUpgradeActionCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for PerformKubernetesComponentUpgradeAction", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewPerformKubernetesComponentUpgradeActionCommandRunner(negativeFakeUtils, PerformKubernetesComponentUpgradeActionErrorSender{})
			command := backuprecoveryv1.GetPerformKubernetesComponentUpgradeActionCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("GetProgressMonitors", func() {
		// put together mock arguments
		XIBMTenantID := `--xibm-tenant-id=tenantId`
		NewAttributeVec := `--new-attribute-vec=[{"key": "testString", "value": {"data": {"OneofData": {}}, "type": 38}}]`
		NewEndTimeSecs := `--new-end-time-secs=26`
		NewExcludeSubTasks := `--new-exclude-sub-tasks=true`
		NewFetchLogsMaxLevel := `--new-fetch-logs-max-level=38`
		NewIncludeEventLogs := `--new-include-event-logs=true`
		NewIncludeFinishedTasks := `--new-include-finished-tasks=true`
		NewMaxTasks := `--new-max-tasks=38`
		NewStartTimeSecs := `--new-start-time-secs=26`
		NewTaskPathVec := `--new-task-path-vec=testString,anotherTestString`
		TaskPathVec := `--task-path-vec=testString,anotherTestString`
		IncludeFinishedTasks := `--include-finished-tasks=true`
		StartTimeSecs := `--start-time-secs=26`
		EndTimeSecs := `--end-time-secs=26`
		MaxTasks := `--max-tasks=38`
		ExcludeSubTasks := `--exclude-sub-tasks=true`

		args := []string{
			XIBMTenantID,
			NewAttributeVec,
			NewEndTimeSecs,
			NewExcludeSubTasks,
			NewFetchLogsMaxLevel,
			NewIncludeEventLogs,
			NewIncludeFinishedTasks,
			NewMaxTasks,
			NewStartTimeSecs,
			NewTaskPathVec,
			TaskPathVec,
			IncludeFinishedTasks,
			StartTimeSecs,
			EndTimeSecs,
			MaxTasks,
			ExcludeSubTasks,
		}

		It("Puts together GetProgressMonitors options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetProgressMonitorsCommandRunner(positiveFakeUtils, GetProgressMonitorsMockSender{})
			command := backuprecoveryv1.GetGetProgressMonitorsCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Reads JSON strings from a file when argument starts with @ symbol", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetProgressMonitorsCommandRunner(positiveFakeUtils, GetProgressMonitorsMockSender{})
			command := backuprecoveryv1.GetGetProgressMonitorsCommand(runner)

			// Set up files for all arguments that support reading a JSON string from a file.
			defer GinkgoRecover()
			NewAttributeVecContents := []byte(`[{"key": "testString", "value": {"data": {"OneofData": {}}, "type": 38}}]`)
			NewAttributeVecFileErr := os.WriteFile("tempdir/new-attribute-vec.json", NewAttributeVecContents, 0644)
			if NewAttributeVecFileErr != nil {
				Fail(NewAttributeVecFileErr.Error())
			}

			XIBMTenantID := `--xibm-tenant-id=tenantId`
			NewAttributeVec := `--new-attribute-vec=@tempdir/new-attribute-vec.json`
			NewEndTimeSecs := `--new-end-time-secs=26`
			NewExcludeSubTasks := `--new-exclude-sub-tasks=true`
			NewFetchLogsMaxLevel := `--new-fetch-logs-max-level=38`
			NewIncludeEventLogs := `--new-include-event-logs=true`
			NewIncludeFinishedTasks := `--new-include-finished-tasks=true`
			NewMaxTasks := `--new-max-tasks=38`
			NewStartTimeSecs := `--new-start-time-secs=26`
			NewTaskPathVec := `--new-task-path-vec=testString,anotherTestString`
			TaskPathVec := `--task-path-vec=testString,anotherTestString`
			IncludeFinishedTasks := `--include-finished-tasks=true`
			StartTimeSecs := `--start-time-secs=26`
			EndTimeSecs := `--end-time-secs=26`
			MaxTasks := `--max-tasks=38`
			ExcludeSubTasks := `--exclude-sub-tasks=true`

			argsWithFiles := []string{
				XIBMTenantID,
				NewAttributeVec,
				NewEndTimeSecs,
				NewExcludeSubTasks,
				NewFetchLogsMaxLevel,
				NewIncludeEventLogs,
				NewIncludeFinishedTasks,
				NewMaxTasks,
				NewStartTimeSecs,
				NewTaskPathVec,
				TaskPathVec,
				IncludeFinishedTasks,
				StartTimeSecs,
				EndTimeSecs,
				MaxTasks,
				ExcludeSubTasks,
			}
			command.SetArgs(argsWithFiles)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for GetProgressMonitors", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetProgressMonitorsCommandRunner(negativeFakeUtils, GetProgressMonitorsErrorSender{})
			command := backuprecoveryv1.GetGetProgressMonitorsCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("ListTenants", func() {
		// put together mock arguments
		Ids := `--ids=testString,anotherTestString`
		Statuses := `--statuses=Active,Inactive,MarkedForDeletion,Deleted`
		LivenessModes := `--liveness-modes=Active,Standby,Suspend`
		OwnershipModes := `--ownership-modes=Primary,Secondary`

		args := []string{
			Ids,
			Statuses,
			LivenessModes,
			OwnershipModes,
		}

		It("Puts together ListTenants options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewListTenantsCommandRunner(positiveFakeUtils, ListTenantsMockSender{})
			command := backuprecoveryv1.GetListTenantsCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for ListTenants", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewListTenantsCommandRunner(negativeFakeUtils, ListTenantsErrorSender{})
			command := backuprecoveryv1.GetListTenantsCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("CreateTenant", func() {
		// put together mock arguments
		Name := `--name=testString`
		TenantIdSuffix := `--tenant-id-suffix=testString`
		Description := `--description=testString`
		IsManagedOnHelios := `--is-managed-on-helios=true`
		Network := `--network={"connectorEnabled": true, "clusterHostname": "testString", "clusterIps": ["testString","anotherTestString"]}`

		args := []string{
			Name,
			TenantIdSuffix,
			Description,
			IsManagedOnHelios,
			Network,
		}

		It("Puts together CreateTenant options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewCreateTenantCommandRunner(positiveFakeUtils, CreateTenantMockSender{})
			command := backuprecoveryv1.GetCreateTenantCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Reads JSON strings from a file when argument starts with @ symbol", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewCreateTenantCommandRunner(positiveFakeUtils, CreateTenantMockSender{})
			command := backuprecoveryv1.GetCreateTenantCommand(runner)

			// Set up files for all arguments that support reading a JSON string from a file.
			defer GinkgoRecover()
			NetworkContents := []byte(`{"connectorEnabled": true, "clusterHostname": "testString", "clusterIps": ["testString","anotherTestString"]}`)
			NetworkFileErr := os.WriteFile("tempdir/network.json", NetworkContents, 0644)
			if NetworkFileErr != nil {
				Fail(NetworkFileErr.Error())
			}

			Name := `--name=testString`
			TenantIdSuffix := `--tenant-id-suffix=testString`
			Description := `--description=testString`
			IsManagedOnHelios := `--is-managed-on-helios=true`
			Network := `--network=@tempdir/network.json`

			argsWithFiles := []string{
				Name,
				TenantIdSuffix,
				Description,
				IsManagedOnHelios,
				Network,
			}
			command.SetArgs(argsWithFiles)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for CreateTenant", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewCreateTenantCommandRunner(negativeFakeUtils, CreateTenantErrorSender{})
			command := backuprecoveryv1.GetCreateTenantCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("UpdateTenant", func() {
		// put together mock arguments
		ID := `--id=testString`
		Name := `--name=testString`
		Description := `--description=testString`
		Network := `--network={"connectorEnabled": true, "clusterHostname": "testString", "clusterIps": ["testString","anotherTestString"]}`

		args := []string{
			ID,
			Name,
			Description,
			Network,
		}

		It("Puts together UpdateTenant options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewUpdateTenantCommandRunner(positiveFakeUtils, UpdateTenantMockSender{})
			command := backuprecoveryv1.GetUpdateTenantCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Reads JSON strings from a file when argument starts with @ symbol", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewUpdateTenantCommandRunner(positiveFakeUtils, UpdateTenantMockSender{})
			command := backuprecoveryv1.GetUpdateTenantCommand(runner)

			// Set up files for all arguments that support reading a JSON string from a file.
			defer GinkgoRecover()
			NetworkContents := []byte(`{"connectorEnabled": true, "clusterHostname": "testString", "clusterIps": ["testString","anotherTestString"]}`)
			NetworkFileErr := os.WriteFile("tempdir/network.json", NetworkContents, 0644)
			if NetworkFileErr != nil {
				Fail(NetworkFileErr.Error())
			}

			ID := `--id=testString`
			Name := `--name=testString`
			Description := `--description=testString`
			Network := `--network=@tempdir/network.json`

			argsWithFiles := []string{
				ID,
				Name,
				Description,
				Network,
			}
			command.SetArgs(argsWithFiles)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for UpdateTenant", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewUpdateTenantCommandRunner(negativeFakeUtils, UpdateTenantErrorSender{})
			command := backuprecoveryv1.GetUpdateTenantCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("DeleteTenant", func() {
		// put together mock arguments
		ID := `--id=testString`

		args := []string{
			ID,
		}

		It("Puts together DeleteTenant options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewDeleteTenantCommandRunner(positiveFakeUtils, DeleteTenantMockSender{})
			command := backuprecoveryv1.GetDeleteTenantCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for DeleteTenant", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewDeleteTenantCommandRunner(negativeFakeUtils, DeleteTenantErrorSender{})
			command := backuprecoveryv1.GetDeleteTenantCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("GetUsers", func() {
		// put together mock arguments
		SessionName := `--session-name=MTczNjc0NzY1OHxEWDhFQVFMX2dBQUJFQUVRQUFELUFZWF9nQUFKQm5OMGNtbHVad3dLQUFoMWMyVnlibUZ0WlFaemRISnBibWNNQndBRllXUnRhVzRHYzNSeWFXNW5EQWNBQlhKdmJHVnpCbk4wY21sdVp3d1FBQTVEVDBoRlUwbFVXVjlCUkUxSlRnWnpkSEpwYm1jTUN3QUpjMmxrY3kxb1lYTm9Cbk4wY21sdVp3d3RBQ3RTYVV4ZmFqQmZOVGxxZFZJeWVIVlZhREJ2UVZGNlUxcEhTVWc1TlZVdFlVWTBjV1JNUjNaTk9VUTBCbk4wY21sdVp3d01BQXBwYmkxamJIVnpkR1Z5QkdKdmIyd0NBZ0FCQm5OMGNtbHVad3dMQUFsaGRYUm9MWFI1Y0dVR2MzUnlhVzVuREFNQUFURUdjM1J5YVc1bkRCRUFEMlY0Y0dseVlYUnBiMjR0ZEdsdFpRWnpkSEpwYm1jTURBQUtNVGN6Tmpnek5EQTFPQVp6ZEhKcGJtY01DZ0FJZFhObGNpMXphV1FHYzNSeWFXNW5EQ0FBSGxNdE1TMHhNREF0TWpFdE16YzRNVFkyTXpVdE1qUXhPRFk1TXpVdE1RWnpkSEpwYm1jTUNBQUdaRzl0WVdsdUJuTjBjbWx1Wnd3SEFBVk1UME5CVEFaemRISnBibWNNQ0FBR2JHOWpZV3hsQm5OMGNtbHVad3dIQUFWbGJpMTFjdz09fGXFZlPU_3Nl46_gPKAw619qs6Pl7PX453Y_lf5BvBBo`
		TenantIds := `--tenant-ids=testString,anotherTestString`
		AllUnderHierarchy := `--all-under-hierarchy=true`
		Usernames := `--usernames=testString,anotherTestString`
		EmailAddresses := `--email-addresses=testString,anotherTestString`
		Domain := `--domain=testString`
		PartialMatch := `--partial-match=true`

		args := []string{
			SessionName,
			TenantIds,
			AllUnderHierarchy,
			Usernames,
			EmailAddresses,
			Domain,
			PartialMatch,
		}

		It("Puts together GetUsers options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetUsersCommandRunner(positiveFakeUtils, GetUsersMockSender{})
			command := backuprecoveryv1.GetGetUsersCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for GetUsers", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewGetUsersCommandRunner(negativeFakeUtils, GetUsersErrorSender{})
			command := backuprecoveryv1.GetGetUsersCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	Describe("UpdateUser", func() {
		// put together mock arguments
		SessionName := `--session-name=MTczNjc0NzY1OHxEWDhFQVFMX2dBQUJFQUVRQUFELUFZWF9nQUFKQm5OMGNtbHVad3dLQUFoMWMyVnlibUZ0WlFaemRISnBibWNNQndBRllXUnRhVzRHYzNSeWFXNW5EQWNBQlhKdmJHVnpCbk4wY21sdVp3d1FBQTVEVDBoRlUwbFVXVjlCUkUxSlRnWnpkSEpwYm1jTUN3QUpjMmxrY3kxb1lYTm9Cbk4wY21sdVp3d3RBQ3RTYVV4ZmFqQmZOVGxxZFZJeWVIVlZhREJ2UVZGNlUxcEhTVWc1TlZVdFlVWTBjV1JNUjNaTk9VUTBCbk4wY21sdVp3d01BQXBwYmkxamJIVnpkR1Z5QkdKdmIyd0NBZ0FCQm5OMGNtbHVad3dMQUFsaGRYUm9MWFI1Y0dVR2MzUnlhVzVuREFNQUFURUdjM1J5YVc1bkRCRUFEMlY0Y0dseVlYUnBiMjR0ZEdsdFpRWnpkSEpwYm1jTURBQUtNVGN6Tmpnek5EQTFPQVp6ZEhKcGJtY01DZ0FJZFhObGNpMXphV1FHYzNSeWFXNW5EQ0FBSGxNdE1TMHhNREF0TWpFdE16YzRNVFkyTXpVdE1qUXhPRFk1TXpVdE1RWnpkSEpwYm1jTUNBQUdaRzl0WVdsdUJuTjBjbWx1Wnd3SEFBVk1UME5CVEFaemRISnBibWNNQ0FBR2JHOWpZV3hsQm5OMGNtbHVad3dIQUFWbGJpMTFjdz09fGXFZlPU_3Nl46_gPKAw619qs6Pl7PX453Y_lf5BvBBo`
		AdUserInfo := `--ad-user-info={"groupSids": ["testString","anotherTestString"], "groups": ["testString","anotherTestString"], "isFloatingUser": true}`
		AdditionalGroupNames := `--additional-group-names=testString,anotherTestString`
		AllowDsoModify := `--allow-dso-modify=true`
		AuditLogSettings := `--audit-log-settings={"readLogging": true}`
		AuthenticationType := `--authentication-type=kAuthLocal`
		ClusterIdentifiers := `--cluster-identifiers=[{"clusterId": 26, "clusterIncarnationId": 26}]`
		CreatedTimeMsecs := `--created-time-msecs=26`
		CurrentPassword := `--current-password=testString`
		Description := `--description=testString`
		Domain := `--domain=testString`
		EffectiveTimeMsecs := `--effective-time-msecs=26`
		EmailAddress := `--email-address=testString`
		ExpiredTimeMsecs := `--expired-time-msecs=26`
		ForcePasswordChange := `--force-password-change=true`
		GoogleAccount := `--google-account={"accountId": "testString", "userId": "testString"}`
		IdpUserInfo := `--idp-user-info={"groupSids": ["testString","anotherTestString"], "groups": ["testString","anotherTestString"], "idpId": 26, "isFloatingUser": true, "issuerId": "testString", "userId": "testString", "vendor": "testString"}`
		IntercomMessengerToken := `--intercom-messenger-token=testString`
		IsAccountLocked := `--is-account-locked=true`
		IsActive := `--is-active=true`
		LastSuccessfulLoginTimeMsecs := `--last-successful-login-time-msecs=26`
		LastUpdatedTimeMsecs := `--last-updated-time-msecs=26`
		MfaInfo := `--mfa-info={"isUserExemptFromMfa": true}`
		MfaMethods := `--mfa-methods=testString,anotherTestString`
		ObjectClass := `--object-class=testString`
		OrgMembership := `--org-membership=[{"bifrostEnabled": true, "isManagedOnHelios": true, "name": "testString", "restricted": true, "roles": ["testString","anotherTestString"], "tenantId": "testString"}]`
		Password := `--password=testString`
		Preferences := `--preferences={"locale": "testString"}`
		PreviousLoginTimeMsecs := `--previous-login-time-msecs=26`
		PrimaryGroupName := `--primary-group-name=testString`
		PrivilegeIds := `--privilege-ids=kPrincipalView,kPrincipalModify,kAppLaunch,kAppsManagement,kOrganizationView,kOrganizationModify,kOrganizationImpersonate,kCloneView,kCloneModify,kClusterView,kClusterModify,kClusterCreate,kClusterSupport,kClusterUpgrade,kClusterRemoteView,kClusterRemoteModify,kClusterExternalTargetView,kClusterExternalTargetModify,kClusterAudit,kAlertView,kAlertModify,kVlanView,kVlanModify,kHybridExtenderView,kHybridExtenderDownload,kAdLdapView,kAdLdapModify,kSchedulerView,kSchedulerModify,kProtectionView,kProtectionModify,kProtectionJobOperate,kProtectionSourceModify,kProtectionPolicyView,kProtectionPolicyModify,kRestoreView,kRestoreModify,kRestoreDownload,kRemoteRestore,kStorageView,kStorageModify,kStorageDomainView,kStorageDomainModify,kAnalyticsView,kAnalyticsModify,kReportsView,kMcmModify,kDataSecurity,kSmbBackup,kSmbRestore,kSmbTakeOwnership,kSmbAuditing,kMcmUnregister,kMcmUpgrade,kMcmModifySuperAdmin,kMcmViewSuperAdmin,kMcmModifyCohesityAdmin,kMcmViewCohesityAdmin,kObjectSearch,kFileDatalockExpiryTimeDecrease`
		Profiles := `--profiles=[{"clusterIdentifiers": [{"clusterId": 26, "clusterIncarnationId": 26}], "isActive": true, "isDeleted": true, "regionIds": ["testString","anotherTestString"], "tenantId": "testString", "tenantName": "testString", "tenantType": "Dmaas"}]`
		Restricted := `--restricted=true`
		Roles := `--roles=testString,anotherTestString`
		S3AccessKeyID := `--s3-access-key-id=testString`
		S3AccountID := `--s3-account-id=testString`
		S3SecretKey := `--s3-secret-key=testString`
		SalesforceAccount := `--salesforce-account={"accountId": "testString", "heliosAccessGrantStatus": "testString", "isDGaaSUser": true, "isDMaaSUser": true, "isDRaaSUser": true, "isRPaaSUser": true, "isSalesUser": true, "isSupportUser": true, "userId": "testString"}`
		Sid := `--sid=testString`
		SpogContext := `--spog-context={"PrimaryClusterId": 26, "PrimaryClusterUserSid": "testString", "PrimaryClusterUsername": "testString"}`
		SubscriptionInfo := `--subscription-info={"classification": {"endDate": "testString", "isActive": true, "isFreeTrial": true, "startDate": "testString"}, "dataProtect": {"endDate": "testString", "isActive": true, "isFreeTrial": true, "isAwsSubscription": true, "isCohesitySubscription": true, "quantity": 26, "startDate": "testString", "tiering": {"backendTiering": true, "frontendTiering": true, "maxRetention": 26}}, "dataProtectAzure": {"endDate": "testString", "isActive": true, "isFreeTrial": true, "quantity": 26, "startDate": "testString", "tiering": {"backendTiering": true, "frontendTiering": true, "maxRetention": 26}}, "fortKnoxAzureCool": {"endDate": "testString", "isActive": true, "isFreeTrial": true, "quantity": 26, "startDate": "testString"}, "fortKnoxAzureHot": {"endDate": "testString", "isActive": true, "isFreeTrial": true, "quantity": 26, "startDate": "testString"}, "fortKnoxCold": {"endDate": "testString", "isActive": true, "isFreeTrial": true, "quantity": 26, "startDate": "testString"}, "ransomware": {"endDate": "testString", "isActive": true, "isFreeTrial": true, "quantity": 26, "startDate": "testString"}, "siteContinuity": {"endDate": "testString", "isActive": true, "isFreeTrial": true, "startDate": "testString"}, "threatProtection": {"endDate": "testString", "isActive": true, "isFreeTrial": true, "startDate": "testString"}}`
		TenantAccesses := `--tenant-accesses=[{"clusterIdentifiers": [{"clusterId": 26, "clusterIncarnationId": 26}], "createdTimeMsecs": 26, "effectiveTimeMsecs": 26, "expiredTimeMsecs": 26, "isAccessActive": true, "isActive": true, "isDeleted": true, "lastUpdatedTimeMsecs": 26, "roles": ["testString","anotherTestString"], "tenantId": "testString", "tenantName": "testString", "tenantType": "Dmaas"}]`
		TenantID := `--tenant-id=testString`
		Username := `--username=testString`

		args := []string{
			SessionName,
			AdUserInfo,
			AdditionalGroupNames,
			AllowDsoModify,
			AuditLogSettings,
			AuthenticationType,
			ClusterIdentifiers,
			CreatedTimeMsecs,
			CurrentPassword,
			Description,
			Domain,
			EffectiveTimeMsecs,
			EmailAddress,
			ExpiredTimeMsecs,
			ForcePasswordChange,
			GoogleAccount,
			IdpUserInfo,
			IntercomMessengerToken,
			IsAccountLocked,
			IsActive,
			LastSuccessfulLoginTimeMsecs,
			LastUpdatedTimeMsecs,
			MfaInfo,
			MfaMethods,
			ObjectClass,
			OrgMembership,
			Password,
			Preferences,
			PreviousLoginTimeMsecs,
			PrimaryGroupName,
			PrivilegeIds,
			Profiles,
			Restricted,
			Roles,
			S3AccessKeyID,
			S3AccountID,
			S3SecretKey,
			SalesforceAccount,
			Sid,
			SpogContext,
			SubscriptionInfo,
			TenantAccesses,
			TenantID,
			Username,
		}

		It("Puts together UpdateUser options model", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewUpdateUserCommandRunner(positiveFakeUtils, UpdateUserMockSender{})
			command := backuprecoveryv1.GetUpdateUserCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Reads JSON strings from a file when argument starts with @ symbol", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewUpdateUserCommandRunner(positiveFakeUtils, UpdateUserMockSender{})
			command := backuprecoveryv1.GetUpdateUserCommand(runner)

			// Set up files for all arguments that support reading a JSON string from a file.
			defer GinkgoRecover()
			AdUserInfoContents := []byte(`{"groupSids": ["testString","anotherTestString"], "groups": ["testString","anotherTestString"], "isFloatingUser": true}`)
			AdUserInfoFileErr := os.WriteFile("tempdir/ad-user-info.json", AdUserInfoContents, 0644)
			if AdUserInfoFileErr != nil {
				Fail(AdUserInfoFileErr.Error())
			}
			AuditLogSettingsContents := []byte(`{"readLogging": true}`)
			AuditLogSettingsFileErr := os.WriteFile("tempdir/audit-log-settings.json", AuditLogSettingsContents, 0644)
			if AuditLogSettingsFileErr != nil {
				Fail(AuditLogSettingsFileErr.Error())
			}
			ClusterIdentifiersContents := []byte(`[{"clusterId": 26, "clusterIncarnationId": 26}]`)
			ClusterIdentifiersFileErr := os.WriteFile("tempdir/cluster-identifiers.json", ClusterIdentifiersContents, 0644)
			if ClusterIdentifiersFileErr != nil {
				Fail(ClusterIdentifiersFileErr.Error())
			}
			GoogleAccountContents := []byte(`{"accountId": "testString", "userId": "testString"}`)
			GoogleAccountFileErr := os.WriteFile("tempdir/google-account.json", GoogleAccountContents, 0644)
			if GoogleAccountFileErr != nil {
				Fail(GoogleAccountFileErr.Error())
			}
			IdpUserInfoContents := []byte(`{"groupSids": ["testString","anotherTestString"], "groups": ["testString","anotherTestString"], "idpId": 26, "isFloatingUser": true, "issuerId": "testString", "userId": "testString", "vendor": "testString"}`)
			IdpUserInfoFileErr := os.WriteFile("tempdir/idp-user-info.json", IdpUserInfoContents, 0644)
			if IdpUserInfoFileErr != nil {
				Fail(IdpUserInfoFileErr.Error())
			}
			MfaInfoContents := []byte(`{"isUserExemptFromMfa": true}`)
			MfaInfoFileErr := os.WriteFile("tempdir/mfa-info.json", MfaInfoContents, 0644)
			if MfaInfoFileErr != nil {
				Fail(MfaInfoFileErr.Error())
			}
			OrgMembershipContents := []byte(`[{"bifrostEnabled": true, "isManagedOnHelios": true, "name": "testString", "restricted": true, "roles": ["testString","anotherTestString"], "tenantId": "testString"}]`)
			OrgMembershipFileErr := os.WriteFile("tempdir/org-membership.json", OrgMembershipContents, 0644)
			if OrgMembershipFileErr != nil {
				Fail(OrgMembershipFileErr.Error())
			}
			PreferencesContents := []byte(`{"locale": "testString"}`)
			PreferencesFileErr := os.WriteFile("tempdir/preferences.json", PreferencesContents, 0644)
			if PreferencesFileErr != nil {
				Fail(PreferencesFileErr.Error())
			}
			ProfilesContents := []byte(`[{"clusterIdentifiers": [{"clusterId": 26, "clusterIncarnationId": 26}], "isActive": true, "isDeleted": true, "regionIds": ["testString","anotherTestString"], "tenantId": "testString", "tenantName": "testString", "tenantType": "Dmaas"}]`)
			ProfilesFileErr := os.WriteFile("tempdir/profiles.json", ProfilesContents, 0644)
			if ProfilesFileErr != nil {
				Fail(ProfilesFileErr.Error())
			}
			SalesforceAccountContents := []byte(`{"accountId": "testString", "heliosAccessGrantStatus": "testString", "isDGaaSUser": true, "isDMaaSUser": true, "isDRaaSUser": true, "isRPaaSUser": true, "isSalesUser": true, "isSupportUser": true, "userId": "testString"}`)
			SalesforceAccountFileErr := os.WriteFile("tempdir/salesforce-account.json", SalesforceAccountContents, 0644)
			if SalesforceAccountFileErr != nil {
				Fail(SalesforceAccountFileErr.Error())
			}
			SpogContextContents := []byte(`{"PrimaryClusterId": 26, "PrimaryClusterUserSid": "testString", "PrimaryClusterUsername": "testString"}`)
			SpogContextFileErr := os.WriteFile("tempdir/spog-context.json", SpogContextContents, 0644)
			if SpogContextFileErr != nil {
				Fail(SpogContextFileErr.Error())
			}
			SubscriptionInfoContents := []byte(`{"classification": {"endDate": "testString", "isActive": true, "isFreeTrial": true, "startDate": "testString"}, "dataProtect": {"endDate": "testString", "isActive": true, "isFreeTrial": true, "isAwsSubscription": true, "isCohesitySubscription": true, "quantity": 26, "startDate": "testString", "tiering": {"backendTiering": true, "frontendTiering": true, "maxRetention": 26}}, "dataProtectAzure": {"endDate": "testString", "isActive": true, "isFreeTrial": true, "quantity": 26, "startDate": "testString", "tiering": {"backendTiering": true, "frontendTiering": true, "maxRetention": 26}}, "fortKnoxAzureCool": {"endDate": "testString", "isActive": true, "isFreeTrial": true, "quantity": 26, "startDate": "testString"}, "fortKnoxAzureHot": {"endDate": "testString", "isActive": true, "isFreeTrial": true, "quantity": 26, "startDate": "testString"}, "fortKnoxCold": {"endDate": "testString", "isActive": true, "isFreeTrial": true, "quantity": 26, "startDate": "testString"}, "ransomware": {"endDate": "testString", "isActive": true, "isFreeTrial": true, "quantity": 26, "startDate": "testString"}, "siteContinuity": {"endDate": "testString", "isActive": true, "isFreeTrial": true, "startDate": "testString"}, "threatProtection": {"endDate": "testString", "isActive": true, "isFreeTrial": true, "startDate": "testString"}}`)
			SubscriptionInfoFileErr := os.WriteFile("tempdir/subscription-info.json", SubscriptionInfoContents, 0644)
			if SubscriptionInfoFileErr != nil {
				Fail(SubscriptionInfoFileErr.Error())
			}
			TenantAccessesContents := []byte(`[{"clusterIdentifiers": [{"clusterId": 26, "clusterIncarnationId": 26}], "createdTimeMsecs": 26, "effectiveTimeMsecs": 26, "expiredTimeMsecs": 26, "isAccessActive": true, "isActive": true, "isDeleted": true, "lastUpdatedTimeMsecs": 26, "roles": ["testString","anotherTestString"], "tenantId": "testString", "tenantName": "testString", "tenantType": "Dmaas"}]`)
			TenantAccessesFileErr := os.WriteFile("tempdir/tenant-accesses.json", TenantAccessesContents, 0644)
			if TenantAccessesFileErr != nil {
				Fail(TenantAccessesFileErr.Error())
			}

			SessionName := `--session-name=MTczNjc0NzY1OHxEWDhFQVFMX2dBQUJFQUVRQUFELUFZWF9nQUFKQm5OMGNtbHVad3dLQUFoMWMyVnlibUZ0WlFaemRISnBibWNNQndBRllXUnRhVzRHYzNSeWFXNW5EQWNBQlhKdmJHVnpCbk4wY21sdVp3d1FBQTVEVDBoRlUwbFVXVjlCUkUxSlRnWnpkSEpwYm1jTUN3QUpjMmxrY3kxb1lYTm9Cbk4wY21sdVp3d3RBQ3RTYVV4ZmFqQmZOVGxxZFZJeWVIVlZhREJ2UVZGNlUxcEhTVWc1TlZVdFlVWTBjV1JNUjNaTk9VUTBCbk4wY21sdVp3d01BQXBwYmkxamJIVnpkR1Z5QkdKdmIyd0NBZ0FCQm5OMGNtbHVad3dMQUFsaGRYUm9MWFI1Y0dVR2MzUnlhVzVuREFNQUFURUdjM1J5YVc1bkRCRUFEMlY0Y0dseVlYUnBiMjR0ZEdsdFpRWnpkSEpwYm1jTURBQUtNVGN6Tmpnek5EQTFPQVp6ZEhKcGJtY01DZ0FJZFhObGNpMXphV1FHYzNSeWFXNW5EQ0FBSGxNdE1TMHhNREF0TWpFdE16YzRNVFkyTXpVdE1qUXhPRFk1TXpVdE1RWnpkSEpwYm1jTUNBQUdaRzl0WVdsdUJuTjBjbWx1Wnd3SEFBVk1UME5CVEFaemRISnBibWNNQ0FBR2JHOWpZV3hsQm5OMGNtbHVad3dIQUFWbGJpMTFjdz09fGXFZlPU_3Nl46_gPKAw619qs6Pl7PX453Y_lf5BvBBo`
			AdUserInfo := `--ad-user-info=@tempdir/ad-user-info.json`
			AdditionalGroupNames := `--additional-group-names=testString,anotherTestString`
			AllowDsoModify := `--allow-dso-modify=true`
			AuditLogSettings := `--audit-log-settings=@tempdir/audit-log-settings.json`
			AuthenticationType := `--authentication-type=kAuthLocal`
			ClusterIdentifiers := `--cluster-identifiers=@tempdir/cluster-identifiers.json`
			CreatedTimeMsecs := `--created-time-msecs=26`
			CurrentPassword := `--current-password=testString`
			Description := `--description=testString`
			Domain := `--domain=testString`
			EffectiveTimeMsecs := `--effective-time-msecs=26`
			EmailAddress := `--email-address=testString`
			ExpiredTimeMsecs := `--expired-time-msecs=26`
			ForcePasswordChange := `--force-password-change=true`
			GoogleAccount := `--google-account=@tempdir/google-account.json`
			IdpUserInfo := `--idp-user-info=@tempdir/idp-user-info.json`
			IntercomMessengerToken := `--intercom-messenger-token=testString`
			IsAccountLocked := `--is-account-locked=true`
			IsActive := `--is-active=true`
			LastSuccessfulLoginTimeMsecs := `--last-successful-login-time-msecs=26`
			LastUpdatedTimeMsecs := `--last-updated-time-msecs=26`
			MfaInfo := `--mfa-info=@tempdir/mfa-info.json`
			MfaMethods := `--mfa-methods=testString,anotherTestString`
			ObjectClass := `--object-class=testString`
			OrgMembership := `--org-membership=@tempdir/org-membership.json`
			Password := `--password=testString`
			Preferences := `--preferences=@tempdir/preferences.json`
			PreviousLoginTimeMsecs := `--previous-login-time-msecs=26`
			PrimaryGroupName := `--primary-group-name=testString`
			PrivilegeIds := `--privilege-ids=kPrincipalView,kPrincipalModify,kAppLaunch,kAppsManagement,kOrganizationView,kOrganizationModify,kOrganizationImpersonate,kCloneView,kCloneModify,kClusterView,kClusterModify,kClusterCreate,kClusterSupport,kClusterUpgrade,kClusterRemoteView,kClusterRemoteModify,kClusterExternalTargetView,kClusterExternalTargetModify,kClusterAudit,kAlertView,kAlertModify,kVlanView,kVlanModify,kHybridExtenderView,kHybridExtenderDownload,kAdLdapView,kAdLdapModify,kSchedulerView,kSchedulerModify,kProtectionView,kProtectionModify,kProtectionJobOperate,kProtectionSourceModify,kProtectionPolicyView,kProtectionPolicyModify,kRestoreView,kRestoreModify,kRestoreDownload,kRemoteRestore,kStorageView,kStorageModify,kStorageDomainView,kStorageDomainModify,kAnalyticsView,kAnalyticsModify,kReportsView,kMcmModify,kDataSecurity,kSmbBackup,kSmbRestore,kSmbTakeOwnership,kSmbAuditing,kMcmUnregister,kMcmUpgrade,kMcmModifySuperAdmin,kMcmViewSuperAdmin,kMcmModifyCohesityAdmin,kMcmViewCohesityAdmin,kObjectSearch,kFileDatalockExpiryTimeDecrease`
			Profiles := `--profiles=@tempdir/profiles.json`
			Restricted := `--restricted=true`
			Roles := `--roles=testString,anotherTestString`
			S3AccessKeyID := `--s3-access-key-id=testString`
			S3AccountID := `--s3-account-id=testString`
			S3SecretKey := `--s3-secret-key=testString`
			SalesforceAccount := `--salesforce-account=@tempdir/salesforce-account.json`
			Sid := `--sid=testString`
			SpogContext := `--spog-context=@tempdir/spog-context.json`
			SubscriptionInfo := `--subscription-info=@tempdir/subscription-info.json`
			TenantAccesses := `--tenant-accesses=@tempdir/tenant-accesses.json`
			TenantID := `--tenant-id=testString`
			Username := `--username=testString`

			argsWithFiles := []string{
				SessionName,
				AdUserInfo,
				AdditionalGroupNames,
				AllowDsoModify,
				AuditLogSettings,
				AuthenticationType,
				ClusterIdentifiers,
				CreatedTimeMsecs,
				CurrentPassword,
				Description,
				Domain,
				EffectiveTimeMsecs,
				EmailAddress,
				ExpiredTimeMsecs,
				ForcePasswordChange,
				GoogleAccount,
				IdpUserInfo,
				IntercomMessengerToken,
				IsAccountLocked,
				IsActive,
				LastSuccessfulLoginTimeMsecs,
				LastUpdatedTimeMsecs,
				MfaInfo,
				MfaMethods,
				ObjectClass,
				OrgMembership,
				Password,
				Preferences,
				PreviousLoginTimeMsecs,
				PrimaryGroupName,
				PrivilegeIds,
				Profiles,
				Restricted,
				Roles,
				S3AccessKeyID,
				S3AccountID,
				S3SecretKey,
				SalesforceAccount,
				Sid,
				SpogContext,
				SubscriptionInfo,
				TenantAccesses,
				TenantID,
				Username,
			}
			command.SetArgs(argsWithFiles)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})

		It("Tests error handling for UpdateUser", func() {
			backuprecoveryv1.Service = &testing_utilities.TestServiceCommandHelper{}
			runner := backuprecoveryv1.NewUpdateUserCommandRunner(negativeFakeUtils, UpdateUserErrorSender{})
			command := backuprecoveryv1.GetUpdateUserCommand(runner)

			command.SetArgs(args)

			_, err := command.ExecuteC()
			Expect(err).To(BeNil())
		})
	})

	// Test the Service Command Getter
	It("Gets the parent command for BackupRecoveryV1", func() {
		backuprecoveryv1.InitializeService(positiveFakeUtils)
		command := backuprecoveryv1.GetBackupRecoveryV1Command(positiveFakeUtils)
		Expect(command.Use).To(Equal("backup-recovery [command] [options]"))
	})

	// Test the analytics header
	It("Sets a custom analytics header on the service instance", func() {
		backuprecoveryv1.InitializeService(positiveFakeUtils)
		command := backuprecoveryv1.GetBackupRecoveryV1Command(positiveFakeUtils)
		// need to explicitly set empty args or the ginkgo default args get picked up and cause errors
		command.SetArgs([]string{})
		command.SetHelpFunc(func(c *cobra.Command, a []string) {
			// calling the parent command without a subcommand will print the help menu
			// stub out the method for the test
		})

		err := command.Execute()
		Expect(err).To(BeNil())

		flagSet := command.Flags()
		backuprecoveryv1.Service.InitializeServiceInstance(flagSet)

		CheckAnalyticsHeader(backuprecoveryv1.ServiceInstance)
	})
	// Test the Service URL global flag
	It("Sets the service URL with a flag", func() {
		backuprecoveryv1.InitializeService(positiveFakeUtils)
		// set the url in the environment to verify that the flag overrides this value
		os.Setenv("BACKUP_RECOVERY_URL", "override-this.com/api")

		// put together mock arguments
		ServiceURL := "--service-url=https://ibm.cloud.com/my-api"

		args := []string{
			ServiceURL,
		}

		command := backuprecoveryv1.GetBackupRecoveryV1Command(positiveFakeUtils)
		command.SetArgs(args)
		command.SetHelpFunc(func(c *cobra.Command, a []string) {
			// calling the parent command without a subcommand will print the help menu
			// stub out the method for the test
		})

		err := command.Execute()
		Expect(err).To(BeNil())

		flagSet := command.Flags()
		backuprecoveryv1.Service.InitializeServiceInstance(flagSet)

		CheckServiceURL(backuprecoveryv1.ServiceInstance)
	})

	Describe("Config command tests", func() {
		// For setting values.
		configSetRunner := backuprecoveryv1.NewConfigSetCommandRunner(positiveFakeUtils)
		configSetCommand := backuprecoveryv1.GetConfigSetCommand(configSetRunner)

		// For cleaning up values.
		configUnsetRunner := backuprecoveryv1.NewConfigUnsetCommandRunner(positiveFakeUtils)
		configUnsetCommand := backuprecoveryv1.GetConfigUnsetCommand(configUnsetRunner)

		It("Service URL", func() {
			backuprecoveryv1.InitializeService(positiveFakeUtils)
			var err error

			configSetCommand.SetArgs([]string{"service-url", "https://ibm.cloud.com/my-api"})
			err = configSetCommand.Execute()
			Expect(err).To(BeNil())

			serviceCommand := backuprecoveryv1.GetBackupRecoveryV1Command(positiveFakeUtils)
			serviceCommand.SetHelpFunc(func(c *cobra.Command, a []string) {})
			flagSet := serviceCommand.Flags()
			backuprecoveryv1.Service.InitializeServiceInstance(flagSet)

			CheckServiceURL(backuprecoveryv1.ServiceInstance)

			// Clean up.
			configUnsetCommand.SetArgs([]string{"service-url"})
			err = configUnsetCommand.Execute()
			Expect(err).To(BeNil())
		})
	})

	Describe("Sets, Gets, and Unsets config options", func() {
		It("Tests  option", func() {
			checkConfigCommandsForOption("service-url", `https://ibm.cloud.com/my-api`)
		})
	})

	Describe(`Utility function tests`, func() {
		It(`Invoke CreateMockMap() successfully`, func() {
			mockMap := CreateMockMap()
			Expect(mockMap).ToNot(BeNil())
		})

		It(`Invoke CreateMockByteArray() successfully`, func() {
			bytes := CreateMockByteArray("VGhpcyBpcyBhIG1vY2sgYnl0ZSBhcnJheSB2YWx1ZS4=")
			Expect(bytes).ToNot(BeNil())
		})

		It(`Invoke CreateMockUUID() successfully`, func() {
			mockUUID := CreateMockUUID("9fab83da-98cb-4f18-a7ba-b6f0435c9673")
			Expect(mockUUID).ToNot(BeNil())
		})

		It(`Invoke CreateMockDate() successfully`, func() {
			mockDate := CreateMockDate("2019-01-01")
			Expect(mockDate).ToNot(BeNil())
		})

		It(`Invoke CreateMockDateTime() successfully`, func() {
			mockDateTime := CreateMockDateTime("2019-01-01T12:00:00.000Z")
			Expect(mockDateTime).ToNot(BeNil())
		})

		It(`Invoke ResolveModel() successfully`, func() {
			model := ResolveModel(map[string]string{
				"foo": "bar",
			})
			Expect(model).ToNot(BeNil())
		})
	})
})

func checkConfigCommandsForOption(name string, exampleValue string) {
	backuprecoveryv1.InitializeService(positiveFakeUtils)
	var err error

	noValueMsg := "No value has been set. Use the 'set' command to set a value."
	okMsg := "OK"

	configSetRunner := backuprecoveryv1.NewConfigSetCommandRunner(positiveFakeUtils)
	configSetCommand := backuprecoveryv1.GetConfigSetCommand(configSetRunner)

	configGetRunner := backuprecoveryv1.NewConfigGetCommandRunner(positiveFakeUtils)
	configGetCommand := backuprecoveryv1.GetConfigGetCommand(configGetRunner)

	configUnsetRunner := backuprecoveryv1.NewConfigUnsetCommandRunner(positiveFakeUtils)
	configUnsetCommand := backuprecoveryv1.GetConfigUnsetCommand(configUnsetRunner)

	// check unset and get without any values set
	configUnsetCommand.SetArgs([]string{name})
	err = configUnsetCommand.Execute()
	Expect(err).To(BeNil())
	Expect(positiveFakeUtils.LastThingSaid).To(Equal(noValueMsg))

	configGetCommand.SetArgs([]string{name})
	err = configGetCommand.Execute()
	Expect(err).To(BeNil())
	Expect(positiveFakeUtils.LastThingSaid).To(Equal(noValueMsg))

	// check set
	configSetCommand.SetArgs([]string{name, exampleValue})
	err = configSetCommand.Execute()
	Expect(err).To(BeNil())
	Expect(positiveFakeUtils.LastThingSaid).To(Equal(okMsg))

	// check that get prints the correct value when set
	configGetCommand.SetArgs([]string{name})
	err = configGetCommand.Execute()
	Expect(err).To(BeNil())
	Expect(positiveFakeUtils.LastThingSaid).To(Equal(exampleValue))

	// check that unset removes the value
	configUnsetCommand.SetArgs([]string{name})
	err = configUnsetCommand.Execute()
	Expect(err).To(BeNil())
	Expect(positiveFakeUtils.LastThingSaid).To(Equal(okMsg))

	configGetCommand.SetArgs([]string{name})
	err = configGetCommand.Execute()
	Expect(err).To(BeNil())
	Expect(positiveFakeUtils.LastThingSaid).To(Equal(noValueMsg))
}
