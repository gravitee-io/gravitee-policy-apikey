## [6.0.4](https://github.com/gravitee-io/gravitee-policy-apikey/compare/6.0.3...6.0.4) (2026-12-01)


### Bug Fixes

* **schema:** accept underscore in apiKeyHeader ([e9f973a](https://github.com/gravitee-io/gravitee-policy-apikey/commit/e9f973ab3d69daaa125f0ec08d02f91ff23722dd))

## [6.0.3](https://github.com/gravitee-io/gravitee-policy-apikey/compare/6.0.2...6.0.3) (2026-10-06)


### Bug Fixes

* **deps:** bump gravitee-apim to 4.12.21 ([b660da0](https://github.com/gravitee-io/gravitee-policy-apikey/commit/b660da0de323af8fbdfdcf7ae5d1036f838ede67))

## [6.0.2](https://github.com/gravitee-io/gravitee-policy-apikey/compare/6.0.1...6.0.2) (2026-08-03)


### Bug Fixes

* stop hardcoding apiKeyHeader default ([d50b566](https://github.com/gravitee-io/gravitee-policy-apikey/commit/d50b566196efdb79a13e549c622e9b6b4254e30d))

## [6.0.1](https://github.com/gravitee-io/gravitee-policy-apikey/compare/6.0.0...6.0.1) (2026-07-07)


### Bug Fixes

* **apikey:** restore custom API Key header toggle in console form ([f1ddd25](https://github.com/gravitee-io/gravitee-policy-apikey/commit/f1ddd25b6abd26e347f4407df721d598d1136007))

# [6.0.0](https://github.com/gravitee-io/gravitee-policy-apikey/compare/5.2.0...6.0.0) (2026-06-17)


### chore

* bump dependencies ([19d6e1f](https://github.com/gravitee-io/gravitee-policy-apikey/commit/19d6e1f3d96299bb8a661a693837dce62d44971f))


### Features

* **apikey:** support Authorization Bearer as a token source ([80f7bc4](https://github.com/gravitee-io/gravitee-policy-apikey/commit/80f7bc48ccee5c549a648afc4014434abea54adb))
* use new logging system ([8f41d0e](https://github.com/gravitee-io/gravitee-policy-apikey/commit/8f41d0e6d8290944df03632e9d263dbc6940a48b))


### BREAKING CHANGES

* bump gravitee-parent

# [5.2.0](https://github.com/gravitee-io/gravitee-policy-apikey/compare/5.1.0...5.2.0) (2025-10-31)


### Features

* make api key header configurable ([bddfa1d](https://github.com/gravitee-io/gravitee-policy-apikey/commit/bddfa1d49b100df0068ef848ca07a3f520f5dbec))

# [5.1.0](https://github.com/gravitee-io/gravitee-policy-apikey/compare/5.0.1...5.1.0) (2025-05-14)


### Features

* handle non md5 credentials for kafka authentication ([6ad81eb](https://github.com/gravitee-io/gravitee-policy-apikey/commit/6ad81eba46fe850d0fed906a69a5088a421d6d58))

## [5.0.1](https://github.com/gravitee-io/gravitee-policy-apikey/compare/5.0.0...5.0.1) (2025-01-08)


### Bug Fixes

* **native kafka:** handle wrong password in sasl plain authent ([bb2e08b](https://github.com/gravitee-io/gravitee-policy-apikey/commit/bb2e08b5e424b7c561a209112165f5ab6e780abc))

# [5.0.0](https://github.com/gravitee-io/gravitee-policy-apikey/compare/4.0.1...5.0.0) (2024-12-30)


### Bug Fixes

* **deps:** bump apim version ([a105ecc](https://github.com/gravitee-io/gravitee-policy-apikey/commit/a105ecc39ec84c26740f4f300988b2cf2c7341b6))
* name may be null ([5698a9c](https://github.com/gravitee-io/gravitee-policy-apikey/commit/5698a9c241f61b8aeca3ad374e5efbd5e53374c2))


### Code Refactoring

* use new HttpSecurityPolicy interface ([6375ced](https://github.com/gravitee-io/gravitee-policy-apikey/commit/6375ced539c07e2c8a7d3e9c1891e609dabeea91))


### Features

* implement kafka policy security methods ([28d844a](https://github.com/gravitee-io/gravitee-policy-apikey/commit/28d844acf17cc884497b3f13abe0e4891c434c7d))


### BREAKING CHANGES

* requires APIM 4.6+

# [5.0.0-alpha.3](https://github.com/gravitee-io/gravitee-policy-apikey/compare/5.0.0-alpha.2...5.0.0-alpha.3) (2024-12-30)


### Bug Fixes

* **deps:** bump apim version ([a105ecc](https://github.com/gravitee-io/gravitee-policy-apikey/commit/a105ecc39ec84c26740f4f300988b2cf2c7341b6))

# [5.0.0-alpha.2](https://github.com/gravitee-io/gravitee-policy-apikey/compare/5.0.0-alpha.1...5.0.0-alpha.2) (2024-10-23)


### Bug Fixes

* name may be null ([5698a9c](https://github.com/gravitee-io/gravitee-policy-apikey/commit/5698a9c241f61b8aeca3ad374e5efbd5e53374c2))

# [5.0.0-alpha.1](https://github.com/gravitee-io/gravitee-policy-apikey/compare/4.0.1...5.0.0-alpha.1) (2024-10-18)


### Code Refactoring

* use new HttpSecurityPolicy interface ([6375ced](https://github.com/gravitee-io/gravitee-policy-apikey/commit/6375ced539c07e2c8a7d3e9c1891e609dabeea91))


### Features

* implement kafka policy security methods ([28d844a](https://github.com/gravitee-io/gravitee-policy-apikey/commit/28d844acf17cc884497b3f13abe0e4891c434c7d))


### BREAKING CHANGES

* requires APIM 4.6+

## [4.0.1](https://github.com/gravitee-io/gravitee-policy-apikey/compare/4.0.0...4.0.1) (2023-07-20)


### Bug Fixes

* update policy description ([9ee986b](https://github.com/gravitee-io/gravitee-policy-apikey/commit/9ee986b2746df61171007cd4a60a3e45f4f927b4))

# [4.0.0](https://github.com/gravitee-io/gravitee-policy-apikey/compare/3.2.1...4.0.0) (2023-07-18)


### Bug Fixes

* bump dependencies versions ([486e5a1](https://github.com/gravitee-io/gravitee-policy-apikey/commit/486e5a11d3bd168f48733b4139cb29746ef99805))
* properly handle api key extraction ([1baff1e](https://github.com/gravitee-io/gravitee-policy-apikey/commit/1baff1ea2bb33cf8173d18f47551a6f8f6e6f101))
* rationalize API Key spelling and casing ([896140b](https://github.com/gravitee-io/gravitee-policy-apikey/commit/896140b6ba0af1624ac6c18f0e5e3ad4499a87ea))
* simplify unauthorized message ([5dfb9d7](https://github.com/gravitee-io/gravitee-policy-apikey/commit/5dfb9d7e994cfb8c6195665b2a2fe31f72424e1e))


### chore

* **deps:** update gravitee-parent ([3e2225e](https://github.com/gravitee-io/gravitee-policy-apikey/commit/3e2225e6501b5a2a65f3cc593d792d713758b8f2))


### BREAKING CHANGES

* **deps:** require Java17
* use apim version 4

# [4.0.0-alpha.4](https://github.com/gravitee-io/gravitee-policy-apikey/compare/4.0.0-alpha.3...4.0.0-alpha.4) (2023-07-13)


### Bug Fixes

* rationalize API Key spelling and casing ([896140b](https://github.com/gravitee-io/gravitee-policy-apikey/commit/896140b6ba0af1624ac6c18f0e5e3ad4499a87ea))

# [4.0.0-alpha.3](https://github.com/gravitee-io/gravitee-policy-apikey/compare/4.0.0-alpha.2...4.0.0-alpha.3) (2023-07-06)


### Bug Fixes

* properly handle api key extraction ([1baff1e](https://github.com/gravitee-io/gravitee-policy-apikey/commit/1baff1ea2bb33cf8173d18f47551a6f8f6e6f101))

# [4.0.0-alpha.2](https://github.com/gravitee-io/gravitee-policy-apikey/compare/4.0.0-alpha.1...4.0.0-alpha.2) (2023-07-05)


### Bug Fixes

* simplify unauthorized message ([5dfb9d7](https://github.com/gravitee-io/gravitee-policy-apikey/commit/5dfb9d7e994cfb8c6195665b2a2fe31f72424e1e))

# [4.0.0-alpha.1](https://github.com/gravitee-io/gravitee-policy-apikey/compare/3.2.1...4.0.0-alpha.1) (2023-07-04)


### Bug Fixes

* bump dependencies versions ([486e5a1](https://github.com/gravitee-io/gravitee-policy-apikey/commit/486e5a11d3bd168f48733b4139cb29746ef99805))


### BREAKING CHANGES

* use apim version 4

## [3.2.1](https://github.com/gravitee-io/gravitee-policy-apikey/compare/3.2.0...3.2.1) (2023-05-29)


### Bug Fixes

* provide execution phase for message apis in manifest ([c402411](https://github.com/gravitee-io/gravitee-policy-apikey/commit/c4024117798eedd42dd336735bfd858cce27c469))

# [3.2.0](https://github.com/gravitee-io/gravitee-policy-apikey/compare/3.1.1...3.2.0) (2023-05-29)


### Features

* provide execution phase in manifest ([1493fbd](https://github.com/gravitee-io/gravitee-policy-apikey/commit/1493fbd5edcbd045322e8c8018bd19de0d900d76))

## [3.1.1](https://github.com/gravitee-io/gravitee-policy-apikey/compare/3.1.0...3.1.1) (2023-04-18)


### Bug Fixes

* clean schema-form to make it compatible with gio-form-json-schema component ([3cbd317](https://github.com/gravitee-io/gravitee-policy-apikey/commit/3cbd3178df2dd3297f2dce702bf800d28e2eb4b4))

# [3.1.0](https://github.com/gravitee-io/gravitee-policy-apikey/compare/3.0.0...3.1.0) (2023-03-17)


### Bug Fixes

* bump gateway api version ([54d0574](https://github.com/gravitee-io/gravitee-policy-apikey/commit/54d0574430ce97b8fbe90b08c4c71ce76eaaf6c7))
* **deps:** upgrade gravitee-bom & alpha version ([c7a40da](https://github.com/gravitee-io/gravitee-policy-apikey/commit/c7a40dade036aaa2b7c1964dd149081e9b334c95))


### Features

* rename 'jupiter' package in 'reactive' ([23129d3](https://github.com/gravitee-io/gravitee-policy-apikey/commit/23129d3364739219c3935d4720a5ba0193a8bf44))

# [3.1.0-alpha.1](https://github.com/gravitee-io/gravitee-policy-apikey/compare/3.0.1-alpha.1...3.1.0-alpha.1) (2023-03-13)


### Features

* rename 'jupiter' package in 'reactive' ([054dcd7](https://github.com/gravitee-io/gravitee-policy-apikey/commit/054dcd7bc558c1ee7846e2f3c0b34446915a4605))

## [3.0.1-alpha.1](https://github.com/gravitee-io/gravitee-policy-apikey/compare/3.0.0...3.0.1-alpha.1) (2023-02-02)


### Bug Fixes

* bump gateway api version ([dfbb801](https://github.com/gravitee-io/gravitee-policy-apikey/commit/dfbb8012b3416d3546d76d412a26c9bae9ead1f5))

# [3.0.0](https://github.com/gravitee-io/gravitee-policy-apikey/compare/2.9.0...3.0.0) (2022-12-09)


### chore

* bump to rxJava ([bae3eff](https://github.com/gravitee-io/gravitee-policy-apikey/commit/bae3eff93cee5ce07e6c2f8e2bbbda59ce91327f))


### BREAKING CHANGES

* rxJava3 required

# [3.0.0-alpha.1](https://github.com/gravitee-io/gravitee-policy-apikey/compare/2.9.0...3.0.0-alpha.1) (2022-10-20)


### chore

* bump to rxJava ([bae3eff](https://github.com/gravitee-io/gravitee-policy-apikey/commit/bae3eff93cee5ce07e6c2f8e2bbbda59ce91327f))


### BREAKING CHANGES

* rxJava3 required

# [2.9.0](https://github.com/gravitee-io/gravitee-policy-apikey/compare/2.8.0...2.9.0) (2022-09-05)


### Bug Fixes

* plan selection for v3 engine ([6c6ae89](https://github.com/gravitee-io/gravitee-policy-apikey/commit/6c6ae894a6a96152cbb9f8ba89eeb3f2981f8890))


### Features

* improve execution context structure ([20fd71a](https://github.com/gravitee-io/gravitee-policy-apikey/commit/20fd71a48b2bb663e207159aa02fd87e37e74a9b)), closes [gravitee-io/issues#8386](https://github.com/gravitee-io/issues/issues/8386)

# [2.8.0](https://github.com/gravitee-io/gravitee-policy-apikey/compare/2.7.0...2.8.0) (2022-08-16)


### Features

* migrate to the new version of Jupiter's SecurityPolicy ([467fab6](https://github.com/gravitee-io/gravitee-policy-apikey/commit/467fab65d7ad1212da15841b2f0c683db158eadd))

# [2.7.0](https://github.com/gravitee-io/gravitee-policy-apikey/compare/2.6.0...2.7.0) (2022-08-08)


### Features

* **sme:** update security policy to be compatible with async reactor ([0aefffe](https://github.com/gravitee-io/gravitee-policy-apikey/commit/0aefffee035173aab12194d90adbf5ba01950410))

# [2.6.0](https://github.com/gravitee-io/gravitee-policy-apikey/compare/2.5.0...2.6.0) (2022-06-28)


### Features

* use services instead of repositoryWrappers and validate subscription ([fd525cb](https://github.com/gravitee-io/gravitee-policy-apikey/commit/fd525cbfd0fcbd02d935f95653a863a341a6c032))

# [2.5.0](https://github.com/gravitee-io/gravitee-policy-apikey/compare/2.4.0...2.5.0) (2022-06-21)


### Features

* **jupiter:** move to Jupiter SecurityPolicy ([28d7be9](https://github.com/gravitee-io/gravitee-policy-apikey/commit/28d7be98ccc209c8c3388ae73c79b9552c0a809a))

# [2.4.0](https://github.com/gravitee-io/gravitee-policy-apikey/compare/2.3.0...2.4.0) (2022-01-20)


### Features

* **headers:** Internal rework and introduce HTTP Headers API ([ab1849d](https://github.com/gravitee-io/gravitee-policy-apikey/commit/ab1849df3f8eb1c3e8955585871ff4b8e61b9ac7)), closes [gravitee-io/issues#6772](https://github.com/gravitee-io/issues/issues/6772)
