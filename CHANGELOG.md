# Changelog

## [0.7.0](https://github.com/axolotlcloud/jita/compare/v0.6.1...v0.7.0) (2027-01-02)


### Features

* **talos/maintenance:** back ceph-pools gate with actuator osd ok-to-stop ([#66](https://github.com/axolotlcloud/jita/issues/66)) ([911f9d2](https://github.com/axolotlcloud/jita/commit/911f9d223b110dcefdaf86f101078c5d5750e752))


### Bug Fixes

* **talos:** keep etcd snapshot writes from filling the page cache ([#74](https://github.com/axolotlcloud/jita/issues/74)) ([b84fd29](https://github.com/axolotlcloud/jita/commit/b84fd29544dddf8004d5ab5b5c951f827d6b9d87))
* **talos:** raise the talos provider's shipped memory default ([#75](https://github.com/axolotlcloud/jita/issues/75)) ([f844148](https://github.com/axolotlcloud/jita/commit/f8441484106729a40f0b6e5929c00ad2a2e513ac))

## [0.6.1](https://github.com/axolotlcloud/jita/compare/v0.6.0...v0.6.1) (2026-12-27)


### Bug Fixes

* **docker:** copy every embedded admission policy into the build ([#68](https://github.com/axolotlcloud/jita/issues/68)) ([d705a19](https://github.com/axolotlcloud/jita/commit/d705a19f3aca1db352f3336b668c6d921710a4b4))

## [0.6.0](https://github.com/axolotlcloud/jita/compare/v0.5.1...v0.6.0) (2026-12-27)


### Features

* freeze talos rollback and clearfence approvals ([#43](https://github.com/axolotlcloud/jita/issues/43)) ([b01f9ee](https://github.com/axolotlcloud/jita/commit/b01f9ee288016a3cce01b6546b3b3be7de72a0f2))
* **talos/maintenance:** accept pass-wide noout, mixed os versions, and post-[#180](https://github.com/axolotlcloud/jita/issues/180) cnpg ([#53](https://github.com/axolotlcloud/jita/issues/53)) ([2d2779d](https://github.com/axolotlcloud/jita/commit/2d2779d39159a6533dfc1121b626650f607389a9))
* **talos/maintenance:** close the windows before unsupervised node maintenance ([#63](https://github.com/axolotlcloud/jita/issues/63)) ([b9f7272](https://github.com/axolotlcloud/jita/commit/b9f7272213067a9039110c6a7fa8874c3cfe7fb0))
* **talos/maintenance:** run nodemaintenance from preflight to restored ([#60](https://github.com/axolotlcloud/jita/issues/60)) ([1da9034](https://github.com/axolotlcloud/jita/commit/1da9034d9e8d76de1b41a7de609dcf11d7afe032))
* **talos:** node-drain identity, admission policy, and a gated drain client ([#56](https://github.com/axolotlcloud/jita/issues/56)) ([2e1967f](https://github.com/axolotlcloud/jita/commit/2e1967fc44e15084cb4a3030a849388cf79585f3))
* **talos:** NodeMaintenance API, grant, digest, and a refusing executor ([#55](https://github.com/axolotlcloud/jita/issues/55)) ([7c81702](https://github.com/axolotlcloud/jita/commit/7c81702db053f299b101d2e7c19d8624d5e4a85b))
* **talos:** preview allowlisted machine config patches ([#44](https://github.com/axolotlcloud/jita/issues/44)) ([f1922c2](https://github.com/axolotlcloud/jita/commit/f1922c220ac6a2ecb82b22396d4cf7035b93751b))


### Bug Fixes

* sanitize error text at the sink, not the source ([#61](https://github.com/axolotlcloud/jita/issues/61)) ([607e779](https://github.com/axolotlcloud/jita/commit/607e779caf8bb0799e7c5fbad610d26c07806506))
* **talos/maintenance:** keep a stop's recovery when a long reconcile fills the source-error record ([#65](https://github.com/axolotlcloud/jita/issues/65)) ([d689a94](https://github.com/axolotlcloud/jita/commit/d689a945ca5c871180d586a19d0b0eb85c3a4ec6))
* **talos:** don't cancel on shutdown and stop deposed-leader terminal status rebasing ([#57](https://github.com/axolotlcloud/jita/issues/57)) ([0670035](https://github.com/axolotlcloud/jita/commit/067003541c5848cd79c9908243e88e71d04aa22d))
* **talos:** name the catalog node in ConfigPatch preview failures ([#64](https://github.com/axolotlcloud/jita/issues/64)) ([da30f20](https://github.com/axolotlcloud/jita/commit/da30f209fa6e0b5908b465b65106e690a56222d9))
* **talos:** verify a dispatched node read-only until its deadline ([#58](https://github.com/axolotlcloud/jita/issues/58)) ([02e225d](https://github.com/axolotlcloud/jita/commit/02e225d6e95382e143e10e1b64d22fbfe9ac07cc))


### Refactoring

* **talos:** extract per-node reboot and upgradeos dispatch ([#59](https://github.com/axolotlcloud/jita/issues/59)) ([edb7f1a](https://github.com/axolotlcloud/jita/commit/edb7f1aac10db4df34152b4635ab2840bf69abbe))

## [0.5.1](https://github.com/axolotlcloud/jita/compare/v0.5.0...v0.5.1) (2026-12-24)


### Bug Fixes

* **cli:** retry transient release failures ([#48](https://github.com/axolotlcloud/jita/issues/48)) ([d676999](https://github.com/axolotlcloud/jita/commit/d6769991e151cb7ec441a9e9d0764546faa16d2a))

## [0.5.0](https://github.com/axolotlcloud/jita/compare/v0.4.1...v0.5.0) (2026-12-24)


### Features

* **talos:** add read-only node maintenance check ([#41](https://github.com/axolotlcloud/jita/issues/41)) ([05543a7](https://github.com/axolotlcloud/jita/commit/05543a7c415965b58d53deee345859d9b022dc56))


### Bug Fixes

* **talos:** count running services without a health check as healthy ([#39](https://github.com/axolotlcloud/jita/issues/39)) ([a7b7b80](https://github.com/axolotlcloud/jita/commit/a7b7b80e9d02f4c6bd95a1de8adbc963bdaf7e33))
* **web:** create the notification lease from jita-controller ([#38](https://github.com/axolotlcloud/jita/issues/38)) ([9715ce4](https://github.com/axolotlcloud/jita/commit/9715ce460fbbdc46e52c9b2b118a13a0f8731c75))

## [0.4.1](https://github.com/axolotlcloud/jita/compare/v0.4.0...v0.4.1) (2026-12-19)


### Bug Fixes

* **talos:** use literal block scalars for validating admission policy expressions ([#35](https://github.com/axolotlcloud/jita/issues/35)) ([3fd4a94](https://github.com/axolotlcloud/jita/commit/3fd4a94d9bc5d2b0f492579b1173a85c26fdce01))

## [0.4.0](https://github.com/axolotlcloud/jita/compare/v0.3.1...v0.4.0) (2026-12-19)


### Features

* **talos:** add break-glass admin grants ([#29](https://github.com/axolotlcloud/jita/issues/29)) ([ce28675](https://github.com/axolotlcloud/jita/commit/ce28675b48ab83b395a0b620a6b95c4fbf5e2a35))
* **talos:** add rollback operation to talos upgrade controller ([#22](https://github.com/axolotlcloud/jita/issues/22)) ([4f6f6d1](https://github.com/axolotlcloud/jita/commit/4f6f6d18376dbb8dd28f506c4b1505dc0bb98e71))
* **talos:** skip bootstrap manifest sync during upgrade-k8s ([#25](https://github.com/axolotlcloud/jita/issues/25)) ([5575319](https://github.com/axolotlcloud/jita/commit/557531959a72a8171758f192bad87f6f2299335e))
* **talos:** sync bootstrap manifests during live upgrade-k8s ([#30](https://github.com/axolotlcloud/jita/issues/30)) ([5db4781](https://github.com/axolotlcloud/jita/commit/5db478163fc3945327992bca9c5f15e9869fa455))


### Bug Fixes

* enforce access request lifecycle and approval scope ([#31](https://github.com/axolotlcloud/jita/issues/31)) ([da07fa5](https://github.com/axolotlcloud/jita/commit/da07fa520134346710d02a2dde55237879e6fa0b))
* **talos:** preserve boot lineage and snapshot exclusion ([#32](https://github.com/axolotlcloud/jita/issues/32)) ([f44eb56](https://github.com/axolotlcloud/jita/commit/f44eb5637855a02b8534280fe89fc1cfe4d2c60c))
* **web:** elect a single notification sender via Lease ([#26](https://github.com/axolotlcloud/jita/issues/26)) ([f13d891](https://github.com/axolotlcloud/jita/commit/f13d891c4911707a7c4fb3f68fe5226a80b2dd92))
* **web:** omit max_age=0 on step-up sign-in ([#28](https://github.com/axolotlcloud/jita/issues/28)) ([980d732](https://github.com/axolotlcloud/jita/commit/980d732bc8ca1749b70451924352d66e4e9bc435))

## [0.3.1](https://github.com/axolotlcloud/jita/compare/v0.3.0...v0.3.1) (2026-12-18)


### Bug Fixes

* **nix:** update the flake's vendorHash for the talos dependencies ([#23](https://github.com/axolotlcloud/jita/issues/23)) ([a649e9b](https://github.com/axolotlcloud/jita/commit/a649e9b00e396648afbcb0131c2c97888d35fcda))

## [0.3.0](https://github.com/axolotlcloud/jita/compare/v0.2.1...v0.3.0) (2026-12-16)


### Features

* add provider-agnostic short-lived credential delivery ([#17](https://github.com/axolotlcloud/jita/issues/17)) ([00c0ba8](https://github.com/axolotlcloud/jita/commit/00c0ba830136a5d0c67537dd19b8f7be91325304))
* **provider:** add talos access provider ([#18](https://github.com/axolotlcloud/jita/issues/18)) ([cd600a4](https://github.com/axolotlcloud/jita/commit/cd600a4688919983105384e397ae2e470727399e))
* **talos:** add tier 2 talosupgrade controller ([#19](https://github.com/axolotlcloud/jita/issues/19)) ([9f02a97](https://github.com/axolotlcloud/jita/commit/9f02a97f1782fe12ecfa2e30b1e8c207c8fde312))

## [0.2.1](https://github.com/axolotlcloud/jita/compare/v0.2.0...v0.2.1) (2026-12-12)


### Bug Fixes

* support kubernetes 1.33 in the admission policy ([#15](https://github.com/axolotlcloud/jita/issues/15)) ([df8cfa0](https://github.com/axolotlcloud/jita/commit/df8cfa04d39c66ca6521d41979d1848b8f4258c7))

## [0.2.0](https://github.com/axolotlcloud/jita/compare/v0.1.0...v0.2.0) (2026-12-12)


### ⚠ BREAKING CHANGES

* install jita from deploy/ and move samples to examples/ ([#14](https://github.com/axolotlcloud/jita/issues/14))
* scope approvers by subject, default grant target from provider, and remove built-in namespace floor
* add AccessProvider, IdentitySource, unified subjects, and approval list
* replace requireRecentAuth with maxAge claim conditions and harden web auth
* key approver entries by name, record single matched value, and raise limits
* replace oidc and kubernetes approver keys with named sources and claim matching
* move target filtering into providers and replace scope with target

### Features

* add AccessProvider, IdentitySource, unified subjects, and approval list ([3f71c91](https://github.com/axolotlcloud/jita/commit/3f71c9170f1ff14e92f317ffc7de072f9f9bbcc4))
* install jita from deploy/ and move samples to examples/ ([#14](https://github.com/axolotlcloud/jita/issues/14)) ([b4afb99](https://github.com/axolotlcloud/jita/commit/b4afb999d8a65848463735abdb87d587247e7117))
* key approver entries by name, record single matched value, and raise limits ([7cfe0a3](https://github.com/axolotlcloud/jita/commit/7cfe0a3d7a2b3c5e9bef6dd03cc55c8fbafca568))
* **kubernetes:** add namespaceSelector to grant config ([b2863b9](https://github.com/axolotlcloud/jita/commit/b2863b979a25ac1455d5f2632cffd47e9fbcc853))
* move target filtering into providers and replace scope with target ([f9424f8](https://github.com/axolotlcloud/jita/commit/f9424f85ae6d3cd86e939523733a0d7b90fc5d5f))
* replace oidc and kubernetes approver keys with named sources and claim matching ([9306b58](https://github.com/axolotlcloud/jita/commit/9306b581fade500daae992a0af8779a03e80df16))
* replace requireRecentAuth with maxAge claim conditions and harden web auth ([cefddc1](https://github.com/axolotlcloud/jita/commit/cefddc154107d246c24c2f6992d920746e1795c2))
* scope approvers by subject, default grant target from provider, and remove built-in namespace floor ([6ac6563](https://github.com/axolotlcloud/jita/commit/6ac6563893b113f55c1ca4c2f9252c2405cbd8d5))


### Bug Fixes

* **controller:** keep expiry on time when provider validation retries ([1eec78c](https://github.com/axolotlcloud/jita/commit/1eec78c142689b86ab4052b62ad8a18c3ed10c7b))
* **controller:** retry transient Validate errors and deny rejected requests early ([38e1f3e](https://github.com/axolotlcloud/jita/commit/38e1f3e0014675fbf7287c7d42bf7eef19233bff))
* fail closed on unknown or unchecked claims and harden approver checks ([76adbd7](https://github.com/axolotlcloud/jita/commit/76adbd75939ac178afd5358509e0770ea235fd0d))
* harden controller scoping, identity binding, requester uid, and cel cost bounds ([6ba7a03](https://github.com/axolotlcloud/jita/commit/6ba7a036df1cdfc5b140075e4e063cfa02ef0b1d))
* harden ownerless cleanup, approval deadline, live source sync, and cookie versioning ([bb7f2d5](https://github.com/axolotlcloud/jita/commit/bb7f2d5b3be27af021acaa15d0a467f6820727a7))


### Documentation

* call RouterOS by its name ([7e0f5e5](https://github.com/axolotlcloud/jita/commit/7e0f5e58fe229de9d904ef1edb43dd2b016e700d))
* name example providers in the readme ([8fe27c2](https://github.com/axolotlcloud/jita/commit/8fe27c213562508e2e860e33f27021dd0e56c12a))
* restructure the readme and move reference material to docs/ ([c709073](https://github.com/axolotlcloud/jita/commit/c709073a511a7b381fe4d83dd650e1398a16adc3))
* use e.g. in the example providers ([89b7764](https://github.com/axolotlcloud/jita/commit/89b7764753053d615f6d74c5d6f86bbcf2baf3d9))
* use the full product names for example providers ([4947cc1](https://github.com/axolotlcloud/jita/commit/4947cc1d7724a9babef04f71c6c7ac9f6dbe314d))

## 0.1.0 (2026-12-11)


### Features

* **api:** add catalog approvers, requireRecentAuth, and approver details ([ab44e8d](https://github.com/axolotlcloud/jita/commit/ab44e8d016a78f3107bad0e96178185103ea96f9))
* **api:** add the accessrequest and catalog types and crds ([3b026d6](https://github.com/axolotlcloud/jita/commit/3b026d631ee44fd2a1910cf145ff23abce3e7b34))
* **catalog:** match approvers against the access catalog ([78fa6e0](https://github.com/axolotlcloud/jita/commit/78fa6e01c116c60e52f2884fd88c29ffca243074))
* **cli:** add the jita command-line interface ([0046313](https://github.com/axolotlcloud/jita/commit/00463135767bf2f49ed0493284a415c9d13a22b7))
* **config:** add the jita-web deployment, service, rbac, and example config ([de2adba](https://github.com/axolotlcloud/jita/commit/de2adbababda7003eb3a59be0f894bde9b27c67d))
* **config:** add the kustomize base, admission policy, and rbac manifests ([fd630ed](https://github.com/axolotlcloud/jita/commit/fd630ed11b7ca6faf334d1ef864cf79444bd9349))
* **config:** give jita-web metrics their own service and set GOMEMLIMIT ([acaf8a8](https://github.com/axolotlcloud/jita/commit/acaf8a8dac9c900f8640406bf908faa65ac2402f))
* **controller:** add the accessrequest controller and policy validation ([e99d5e6](https://github.com/axolotlcloud/jita/commit/e99d5e67426e4bd67a8b05c7ddebf95812a38e61))
* **controller:** deny approvals from anyone who isn't a catalog approver ([b810b39](https://github.com/axolotlcloud/jita/commit/b810b39e0fe998a17aacca041976ad6c75d27204))
* **controller:** revoke active grants whose approver leaves the catalog ([dd6c01a](https://github.com/axolotlcloud/jita/commit/dd6c01a4883d69644fda7b6f706512587283ba68))
* let kubernetes groups approve and list service accounts by name only ([85c6e7f](https://github.com/axolotlcloud/jita/commit/85c6e7f0491991a12c634af594eda139729bc817))
* make cluster scope an explicit catalog choice ([e14ca82](https://github.com/axolotlcloud/jita/commit/e14ca82e2cd2337b1e5f81a57cec103170335d60))
* **notify:** add discord and json webhook notifiers ([b935638](https://github.com/axolotlcloud/jita/commit/b935638d86c85e02d47260ee11b818f84bcc741f))
* **notify:** sign webhook deliveries with a timestamp and delivery id ([5b5c281](https://github.com/axolotlcloud/jita/commit/5b5c2816726e29d8588b37dc48573c2094a4e165))
* **policy:** restrict the web interface and require listed approvers ([90f1213](https://github.com/axolotlcloud/jita/commit/90f12136f94cc43161186ad3ba6fb1c0f00787a7))
* replace catalog subject with subjects and bind grants to the requester ([27791aa](https://github.com/axolotlcloud/jita/commit/27791aacf4a112a46205048c2fd88fdfa4cabbae))
* ship the sample grant roles, namespaces, and an approver role ([4d6e496](https://github.com/axolotlcloud/jita/commit/4d6e496f491f571901aea0005d2b484de8450224))
* show requests before approval and escape untrusted cli output ([f52a765](https://github.com/axolotlcloud/jita/commit/f52a76536e3da3ee8240ebeae1aee33d0e4c51ec))
* **web:** accept the asymmetric id token algorithms the provider advertises ([7af8f6d](https://github.com/axolotlcloud/jita/commit/7af8f6d029b713790baf5edc0a92fd2dd83a160a))
* **web:** add oidc sign-in, sealed sessions, and server scaffolding ([2f3544c](https://github.com/axolotlcloud/jita/commit/2f3544c8158186a7438623a86750b350b6e56646))
* **web:** add the jita-web command ([f22a7b2](https://github.com/axolotlcloud/jita/commit/f22a7b27eb3a19d25ad8bb9af822583e22a25db5))
* **web:** add the pending, active, history, and request pages ([a3f76cf](https://github.com/axolotlcloud/jita/commit/a3f76cfc6b53bf4dc614de65cdee59a84045dcf8))
* **web:** explain when the identity provider omits groups ([de38b9c](https://github.com/axolotlcloud/jita/commit/de38b9c5041fd6d0f44f4734fa4f6f05c8bdcb28))
* **web:** let approvers revoke approved requests before they're granted ([ac11256](https://github.com/axolotlcloud/jita/commit/ac11256b87053e91abff3b351d323dabce18091a))
* **web:** read the oidc client id from a file ([0bc1258](https://github.com/axolotlcloud/jita/commit/0bc12580a5bf617391b19878a1f1d3cbb85f74d8))
* **web:** shorten sessions to an hour and revoke them on sign-out ([1169e99](https://github.com/axolotlcloud/jita/commit/1169e995c7b06031fad88c36ee2d8c05023d19ea))


### Bug Fixes

* compute grant expiry in the controller and reserve grant fields for it ([a5d48e4](https://github.com/axolotlcloud/jita/commit/a5d48e4e294753d24a379afff186ae183106210a))
* **config:** pin the jita-web image to the release version ([f4f50dd](https://github.com/axolotlcloud/jita/commit/f4f50dd6153edfc495e2c4a129c0b0457bb936de))
* derive forbidden namespaces from the controller's flags ([2bd458d](https://github.com/axolotlcloud/jita/commit/2bd458dfcab1672f7f0c816c73ae50d7a6950912))
* end grants before reading the catalog and fail closed without it ([854fcf5](https://github.com/axolotlcloud/jita/commit/854fcf59a9f75c880bb568e1861faeb8a6a0e758))
* give providers a copy of the request and deny unbindable roles ([f837cb5](https://github.com/axolotlcloud/jita/commit/f837cb56f3632b7a7672654a9612254191ece019))
* keep terminal phases final and approvals within the pending deadline ([7f4b948](https://github.com/axolotlcloud/jita/commit/7f4b9485b5ce841f03a1ad52a0cd0e1d8420d7ad))
* keep web identities and kubernetes approver entries apart ([4d96390](https://github.com/axolotlcloud/jita/commit/4d96390b42fd67213c8293266d8e81070f4e75a8))
* **notify:** drop events sent after the dispatcher closes ([bb6f0cf](https://github.com/axolotlcloud/jita/commit/bb6f0cf11ce89247463751cf0f9ef0452427b2ae))
* record approver details only as the approver matched, and show approvedBy first ([6e5e4e9](https://github.com/axolotlcloud/jita/commit/6e5e4e9f0fc7b3ee91bf3982597eb2d67996d436))
* release the jita run grant on hangup and stop the command gracefully ([b32c6f0](https://github.com/axolotlcloud/jita/commit/b32c6f04dc808b6763df91af5d430a714f99e107))
* remove a deleted request's bindings when its name is reused ([8f5d409](https://github.com/axolotlcloud/jita/commit/8f5d409a9d15997f412aba79852be15d92414268))
* revoke active grants the catalog no longer allows ([90ca418](https://github.com/axolotlcloud/jita/commit/90ca418a182163520b84bea6b6bef6abb2aa469c))
* revoke only bindings created for the request ([0472af2](https://github.com/axolotlcloud/jita/commit/0472af29ae1bae2c92080be60019c60fa613f49d))
* route revocation and expiry by the provider that granted ([5d78796](https://github.com/axolotlcloud/jita/commit/5d78796b0120d1122d23af968f24209d63b02daf))
* **web:** announce only connectivity changes to screen readers ([44db7f6](https://github.com/axolotlcloud/jita/commit/44db7f6b86045c93094c0682555f708a157885bb))
* **web:** apply email_verified only to the standard email claim ([7e2e005](https://github.com/axolotlcloud/jita/commit/7e2e0058de840f6502e461ea93029ab91ef4c789))
* **web:** keep phone buttons on one line and show tabs on request pages ([642cb72](https://github.com/axolotlcloud/jita/commit/642cb72c1d0880a2353402bb09244c2047cda044))
* **web:** limit failed sign-ins per client instead of every sign-in ([37e143c](https://github.com/axolotlcloud/jita/commit/37e143ca09a15f52c5194b5f704479c0aae67ec2))
* **web:** quote the issuer and subject in the suggested approver entry ([59d90ec](https://github.com/axolotlcloud/jita/commit/59d90ec6c7647e12ff8466a352e07bbbfaf9af1a))
* **web:** require https for the base url and drop default ports ([c13070d](https://github.com/axolotlcloud/jita/commit/c13070db169e233d8aa91020b9f5e10fdbc09050))
* **web:** start step-up sign-in from a link instead of a redirect ([a1c539b](https://github.com/axolotlcloud/jita/commit/a1c539b72e8afa2c6e34c49568e237244c2fb14b))


### Refactoring

* configure requester subject via catalog spec and trim redundant comments ([a338301](https://github.com/axolotlcloud/jita/commit/a338301d4e289ccca6a5fb59f45cd39d59067445))
* introduce multi-provider architecture, lease leader election, and jita-system namespace split ([392328a](https://github.com/axolotlcloud/jita/commit/392328ac5a79e8d0477e7291388a31d0c7e6c9a4))
* rename accesspolicy to accesscatalog ([49ad30c](https://github.com/axolotlcloud/jita/commit/49ad30ccfa5594ab8d8d2996817c8662e5eb9196))
* rename catalog crd and references to accesspolicy ([3d895e7](https://github.com/axolotlcloud/jita/commit/3d895e788cd8b12d504cc7fa659e8f5f3a828aa4))


### Documentation

* add a readme ([8cd2684](https://github.com/axolotlcloud/jita/commit/8cd2684efe25735e46791ac3f525f2f98b66ebba))
* add a security section to the readme ([5b2a914](https://github.com/axolotlcloud/jita/commit/5b2a9142fbcb63fa7d0264a463bae9910c41916e))
* document approvers and the web interface ([44c8756](https://github.com/axolotlcloud/jita/commit/44c8756215c464475bc7f48863a6dfcbdde2fd61))
* make README general-audience and document CLI and deployment ([7fbfd5d](https://github.com/axolotlcloud/jita/commit/7fbfd5de2840505c331e95c45a01fed06833e650))
* note that jita-web logs approver names and emails ([16bf6cb](https://github.com/axolotlcloud/jita/commit/16bf6cb105281018f36135a04f3ecf9d763204d8))
* state the trust placed in the jita-web service account ([757c03a](https://github.com/axolotlcloud/jita/commit/757c03aea3b04940f4d6059fa9066ebeea4cb1ad))
* update readme for catalog-configured requester subject ([7db8c5e](https://github.com/axolotlcloud/jita/commit/7db8c5e509682b6ae953c473185fd2712f9b4911))

## Changelog
