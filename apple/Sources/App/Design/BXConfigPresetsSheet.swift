import SwiftUI
import AetherKit

// Popular rule-only configuration presets (SPEC §5.4: zero bundled proxy nodes
// or subscriptions). Built-in presets import immediately offline via
// `importSubscription`; community presets download standard open-source `.conf`
// rule files via `addSubscriptionUrl`.

struct BXConfigPreset: Identifiable {
    enum Source {
        case builtin(fileName: String, content: String)
        case remote(cdnUrl: String, githubUrl: String)
    }

    let id: String
    let title: String
    let subtitle: String
    let tag: String
    let fileName: String
    let source: Source

    var isRemote: Bool {
        if case .remote = source { return true }
        return false
    }
}

enum BXConfigPresetCatalog {
    static let builtinPresets: [BXConfigPreset] = [
        BXConfigPreset(
            id: "builtin-cn-direct",
            title: "国内直连 · 海外代理（黑名单）",
            subtitle: "国内主流服务、Apple/iCloud 与局域网直连，其余流量走代理",
            tag: "离线",
            fileName: "blacklist-cn-direct.conf",
            source: .builtin(fileName: "blacklist-cn-direct.conf", content: cnDirectTemplate)
        ),
        BXConfigPreset(
            id: "builtin-global-whitelist",
            title: "常用海外与 AI 代理（白名单）",
            subtitle: "仅 Google、GitHub、AI 与流媒体等走代理，其余默认直连",
            tag: "离线",
            fileName: "whitelist-global-proxy.conf",
            source: .builtin(fileName: "whitelist-global-proxy.conf", content: globalWhitelistTemplate)
        ),
        BXConfigPreset(
            id: "builtin-ai-dev-adblock",
            title: "AI 与开发分流 + 精简去广告",
            subtitle: "拦截常见广告与统计域名，AI 与开发平台走代理，国内直连",
            tag: "离线",
            fileName: "ai-dev-adblock.conf",
            source: .builtin(fileName: "ai-dev-adblock.conf", content: aiDevAdblockTemplate)
        ),
        BXConfigPreset(
            id: "builtin-adblock-direct",
            title: "极简去广告（全部直连）",
            subtitle: "仅拦截常见广告与埋点域名，其余全部直连，不经过代理节点",
            tag: "离线",
            fileName: "adblock-direct.conf",
            source: .builtin(fileName: "adblock-direct.conf", content: adblockDirectTemplate)
        ),
    ]

    static let communityPresets: [BXConfigPreset] = [
        BXConfigPreset(
            id: "johnshall-cnip-ad",
            title: "Johnshall · 国内 IP 直连 + 去广告",
            subtitle: "社区热门 Shadowrocket 规则配置，国内直连 + 广告拦截",
            tag: "CDN",
            fileName: "Johnshall-国内直连去广告.conf",
            source: .remote(
                cdnUrl: "https://cdn.jsdelivr.net/gh/Johnshall/Shadowrocket-ADBlock-Rules-Forever@release/sr_cnip_ad.conf",
                githubUrl: "https://raw.githubusercontent.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever/release/sr_cnip_ad.conf"
            )
        ),
        BXConfigPreset(
            id: "johnshall-banlist-ad",
            title: "Johnshall · 黑名单分流 + 去广告",
            subtitle: "Top500 黑名单模式，命中列表走代理，其余直连并去广告",
            tag: "CDN",
            fileName: "Johnshall-黑名单去广告.conf",
            source: .remote(
                cdnUrl: "https://cdn.jsdelivr.net/gh/Johnshall/Shadowrocket-ADBlock-Rules-Forever@release/sr_top500_banlist_ad.conf",
                githubUrl: "https://raw.githubusercontent.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever/release/sr_top500_banlist_ad.conf"
            )
        ),
        BXConfigPreset(
            id: "johnshall-whitelist-ad",
            title: "Johnshall · 白名单分流 + 去广告",
            subtitle: "Top500 白名单模式，国内站点直连，其余走代理并去广告",
            tag: "CDN",
            fileName: "Johnshall-白名单去广告.conf",
            source: .remote(
                cdnUrl: "https://cdn.jsdelivr.net/gh/Johnshall/Shadowrocket-ADBlock-Rules-Forever@release/sr_top500_whitelist_ad.conf",
                githubUrl: "https://raw.githubusercontent.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever/release/sr_top500_whitelist_ad.conf"
            )
        ),
        BXConfigPreset(
            id: "johnshall-backcn-ad",
            title: "Johnshall · 海外回国分流 + 去广告",
            subtitle: "适合身在海外，将国内音视频服务指向代理、其余直连",
            tag: "CDN",
            fileName: "Johnshall-回国去广告.conf",
            source: .remote(
                cdnUrl: "https://cdn.jsdelivr.net/gh/Johnshall/Shadowrocket-ADBlock-Rules-Forever@release/sr_backcn_ad.conf",
                githubUrl: "https://raw.githubusercontent.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever/release/sr_backcn_ad.conf"
            )
        ),
    ]

    // MARK: - Rule-only built-in templates (zero proxy nodes)

    private static let commonGeneral = """
    [General]
    bypass-system = true
    skip-proxy = 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, localhost, *.local
    dns-server = 223.5.5.5, 119.29.29.29, 1.1.1.1, 8.8.8.8
    """

    private static let lanDirectRules = """
    IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
    IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
    IP-CIDR,172.16.0.0/12,DIRECT,no-resolve
    IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
    IP-CIDR,100.64.0.0/10,DIRECT,no-resolve
    DOMAIN-SUFFIX,local,DIRECT
    """

    private static let cnDirectRules = """
    DOMAIN-SUFFIX,cn,DIRECT
    DOMAIN-SUFFIX,baidu.com,DIRECT
    DOMAIN-SUFFIX,qq.com,DIRECT
    DOMAIN-SUFFIX,weixin.qq.com,DIRECT
    DOMAIN-SUFFIX,wechat.com,DIRECT
    DOMAIN-SUFFIX,alipay.com,DIRECT
    DOMAIN-SUFFIX,alicdn.com,DIRECT
    DOMAIN-SUFFIX,aliyun.com,DIRECT
    DOMAIN-SUFFIX,taobao.com,DIRECT
    DOMAIN-SUFFIX,tmall.com,DIRECT
    DOMAIN-SUFFIX,jd.com,DIRECT
    DOMAIN-SUFFIX,pinduoduo.com,DIRECT
    DOMAIN-SUFFIX,bilibili.com,DIRECT
    DOMAIN-SUFFIX,hdslb.com,DIRECT
    DOMAIN-SUFFIX,zhihu.com,DIRECT
    DOMAIN-SUFFIX,douyin.com,DIRECT
    DOMAIN-SUFFIX,bytedance.com,DIRECT
    DOMAIN-SUFFIX,xiaohongshu.com,DIRECT
    DOMAIN-SUFFIX,weibo.com,DIRECT
    DOMAIN-SUFFIX,163.com,DIRECT
    DOMAIN-SUFFIX,126.net,DIRECT
    DOMAIN-SUFFIX,meituan.com,DIRECT
    DOMAIN-SUFFIX,amap.com,DIRECT
    DOMAIN-SUFFIX,ctrip.com,DIRECT
    DOMAIN-SUFFIX,mi.com,DIRECT
    DOMAIN-SUFFIX,huawei.com,DIRECT
    DOMAIN-SUFFIX,apple.com,DIRECT
    DOMAIN-SUFFIX,icloud.com,DIRECT
    DOMAIN-SUFFIX,mzstatic.com,DIRECT
    DOMAIN-SUFFIX,cdn-apple.com,DIRECT
    GEOIP,CN,DIRECT
    """

    private static let adRejectRules = """
    DOMAIN-SUFFIX,doubleclick.net,REJECT
    DOMAIN-SUFFIX,googlesyndication.com,REJECT
    DOMAIN-SUFFIX,googleadservices.com,REJECT
    DOMAIN-SUFFIX,google-analytics.com,REJECT
    DOMAIN-SUFFIX,app-measurement.com,REJECT
    DOMAIN-SUFFIX,adservice.google.com,REJECT
    DOMAIN-SUFFIX,ads.twitter.com,REJECT
    DOMAIN-SUFFIX,ads-api.twitter.com,REJECT
    DOMAIN-SUFFIX,ad.qq.com,REJECT
    DOMAIN-SUFFIX,e.qq.com,REJECT
    DOMAIN-SUFFIX,gdt.qq.com,REJECT
    DOMAIN-SUFFIX,pos.baidu.com,REJECT
    DOMAIN-SUFFIX,cpro.baidu.com,REJECT
    DOMAIN-SUFFIX,hm.baidu.com,REJECT
    DOMAIN-SUFFIX,umeng.com,REJECT
    DOMAIN-SUFFIX,umengcloud.com,REJECT
    DOMAIN-SUFFIX,pangolin-sdk-toutiao.com,REJECT
    DOMAIN-SUFFIX,pglstatp-toutiao.com,REJECT
    DOMAIN-SUFFIX,ad.weibo.com,REJECT
    DOMAIN-SUFFIX,ad.12306.cn,REJECT
    DOMAIN-SUFFIX,ad.xiaomi.com,REJECT
    DOMAIN-SUFFIX,adjust.com,REJECT
    DOMAIN-SUFFIX,appsflyer.com,REJECT
    """

    private static let globalProxyRules = """
    DOMAIN-SUFFIX,google.com,PROXY
    DOMAIN-SUFFIX,googleapis.com,PROXY
    DOMAIN-SUFFIX,gstatic.com,PROXY
    DOMAIN-SUFFIX,youtube.com,PROXY
    DOMAIN-SUFFIX,googlevideo.com,PROXY
    DOMAIN-SUFFIX,ytimg.com,PROXY
    DOMAIN-SUFFIX,gmail.com,PROXY
    DOMAIN-SUFFIX,github.com,PROXY
    DOMAIN-SUFFIX,githubusercontent.com,PROXY
    DOMAIN-SUFFIX,githubassets.com,PROXY
    DOMAIN-SUFFIX,openai.com,PROXY
    DOMAIN-SUFFIX,chatgpt.com,PROXY
    DOMAIN-SUFFIX,oaistatic.com,PROXY
    DOMAIN-SUFFIX,oaiusercontent.com,PROXY
    DOMAIN-SUFFIX,anthropic.com,PROXY
    DOMAIN-SUFFIX,claude.ai,PROXY
    DOMAIN-SUFFIX,gemini.google.com,PROXY
    DOMAIN-SUFFIX,deepmind.com,PROXY
    DOMAIN-SUFFIX,huggingface.co,PROXY
    DOMAIN-SUFFIX,cursor.sh,PROXY
    DOMAIN-SUFFIX,cursor.com,PROXY
    DOMAIN-SUFFIX,telegram.org,PROXY
    DOMAIN-SUFFIX,t.me,PROXY
    DOMAIN-SUFFIX,x.com,PROXY
    DOMAIN-SUFFIX,twitter.com,PROXY
    DOMAIN-SUFFIX,twimg.com,PROXY
    DOMAIN-SUFFIX,reddit.com,PROXY
    DOMAIN-SUFFIX,redd.it,PROXY
    DOMAIN-SUFFIX,wikipedia.org,PROXY
    DOMAIN-SUFFIX,netflix.com,PROXY
    DOMAIN-SUFFIX,nflxvideo.net,PROXY
    DOMAIN-SUFFIX,spotify.com,PROXY
    DOMAIN-SUFFIX,discord.com,PROXY
    DOMAIN-SUFFIX,discordapp.com,PROXY
    DOMAIN-SUFFIX,stackoverflow.com,PROXY
    DOMAIN-SUFFIX,docker.io,PROXY
    DOMAIN-SUFFIX,npmjs.org,PROXY
    """

    private static let cnDirectTemplate = """
    \(commonGeneral)

    [Rule]
    \(cnDirectRules)
    \(lanDirectRules)
    FINAL,PROXY
    """

    private static let globalWhitelistTemplate = """
    \(commonGeneral)

    [Rule]
    \(globalProxyRules)
    \(lanDirectRules)
    FINAL,DIRECT
    """

    private static let aiDevAdblockTemplate = """
    \(commonGeneral)

    [Rule]
    \(adRejectRules)
    \(globalProxyRules)
    \(cnDirectRules)
    \(lanDirectRules)
    FINAL,PROXY
    """

    private static let adblockDirectTemplate = """
    \(commonGeneral)

    [Rule]
    \(adRejectRules)
    \(lanDirectRules)
    FINAL,DIRECT
    """
}

struct BXConfigPresetsSheet: View {
    @ObservedObject var vm: AetherViewModel
    @Environment(\.dismiss) private var dismiss
    @State private var importedIds: Set<String> = []
    @State private var useCdnMirror: Bool = true
    @State private var customUrl: String = ""
    @State private var customName: String = ""

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: BX.Metric.gap) {
                    Text("以下均为纯分流与去广告规则模板，不包含任何代理节点。导入后会出现在「本地配置」中，可随时切换、更新或删除。")
                        .font(BX.Typo.note)
                        .foregroundStyle(BX.Palette.text2)
                        .padding(.horizontal, 4)

                    customUrlSection
                    presetSection(title: "内置规则模板（离线即时导入）", items: BXConfigPresetCatalog.builtinPresets)
                    communitySection
                }
                .padding(.horizontal, BX.Metric.pagePadding)
                .padding(.top, 12)
                .padding(.bottom, 20)
            }
            .background(BX.Palette.ink.ignoresSafeArea())
            .navigationTitle("热门规则配置")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("完成") { dismiss() }
                }
            }
        }
    }

    private var customUrlSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("手动填入地址下载 / 更新")
                .font(BX.Typo.section)
                .foregroundStyle(BX.Palette.text2)
                .padding(.leading, 4)
            BXCard(padding: 16) {
                TextField("粘贴 .conf / .yaml / .json 配置地址", text: $customUrl)
                    .font(BX.Typo.body)
                    .foregroundStyle(BX.Palette.text)
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    .keyboardType(.URL)
                    #endif
                Divider().overlay(BX.Palette.divider)
                TextField("配置名称（可选，如 my-rules.conf）", text: $customName)
                    .font(BX.Typo.body)
                    .foregroundStyle(BX.Palette.text)
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                Button {
                    BXHaptics.tap()
                    let url = customUrl.trimmingCharacters(in: .whitespacesAndNewlines)
                    let name = customName.trimmingCharacters(in: .whitespacesAndNewlines)
                    vm.addSubscriptionUrl(url: url, name: name.isEmpty ? nil : name, userAgent: nil)
                    customUrl = ""
                    customName = ""
                } label: {
                    HStack(spacing: 6) {
                        if vm.isBusy { ProgressView().controlSize(.small) }
                        Text(vm.isBusy ? "下载中..." : "下载并导入")
                    }
                }
                .buttonStyle(BXCapsuleButtonStyle(tone: .primary))
                .disabled(vm.isBusy || customUrl.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
    }

    private var communitySection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("开源社区热门配置（在线下载）")
                .font(BX.Typo.section)
                .foregroundStyle(BX.Palette.text2)
                .padding(.leading, 4)
            BXSegmented(
                options: [(true, "jsDelivr 加速源"), (false, "GitHub 原源")],
                selection: $useCdnMirror,
                accessibilityTitle: "下载源"
            )
            BXCard(padding: 0) {
                VStack(spacing: 0) {
                    ForEach(Array(BXConfigPresetCatalog.communityPresets.enumerated()), id: \.element.id) { index, preset in
                        if index > 0 {
                            Divider().overlay(BX.Palette.divider).padding(.leading, 16)
                        }
                        presetRow(preset)
                    }
                }
            }
        }
    }

    private func presetSection(title: String, items: [BXConfigPreset]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title)
                .font(BX.Typo.section)
                .foregroundStyle(BX.Palette.text2)
                .padding(.leading, 4)
            BXCard(padding: 0) {
                VStack(spacing: 0) {
                    ForEach(Array(items.enumerated()), id: \.element.id) { index, preset in
                        if index > 0 {
                            Divider().overlay(BX.Palette.divider).padding(.leading, 16)
                        }
                        presetRow(preset)
                    }
                }
            }
        }
    }

    private func presetRow(_ preset: BXConfigPreset) -> some View {
        let alreadyExists = importedIds.contains(preset.id)
            || vm.configFiles.contains { $0.name.caseInsensitiveCompare(preset.fileName) == .orderedSame }

        return HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(preset.title)
                        .font(BX.Typo.rowTitle)
                        .foregroundStyle(BX.Palette.text)
                    Text(preset.tag)
                        .font(BX.Typo.note.weight(.semibold))
                        .foregroundStyle(preset.isRemote ? BX.Palette.tide : BX.Palette.ember)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1)
                        .background(
                            Capsule(style: .continuous)
                                .fill(preset.isRemote ? BX.Palette.badge : BX.Palette.emberSoft)
                        )
                        .fixedSize()
                }
                Text(preset.subtitle)
                    .font(BX.Typo.note)
                    .foregroundStyle(BX.Palette.text2)
            }
            .accessibilityElement(children: .combine)
            Spacer(minLength: 8)
            Button {
                BXHaptics.tap()
                importPreset(preset)
            } label: {
                Text(alreadyExists ? (preset.isRemote ? "重新下载" : "已添加") : (preset.isRemote ? "下载" : "添加"))
                    .font(BX.Typo.note.weight(.semibold))
                    .foregroundStyle(alreadyExists ? BX.Palette.text2 : BX.Palette.onEmber)
                    .padding(.horizontal, 12)
                    .frame(minHeight: 32)
                    .background(
                        Capsule(style: .continuous)
                            .fill(alreadyExists ? BX.Palette.raised : BX.Palette.ember)
                    )
            }
            .buttonStyle(.plain)
            .disabled(vm.isBusy && preset.isRemote)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .frame(minHeight: BX.Metric.minTap)
    }

    private func importPreset(_ preset: BXConfigPreset) {
        importedIds.insert(preset.id)
        switch preset.source {
        case .builtin(let fileName, let content):
            vm.importSubscription(rawContent: content, sourceUrl: fileName)
        case .remote(let cdnUrl, let githubUrl):
            vm.addSubscriptionUrl(
                url: useCdnMirror ? cdnUrl : githubUrl,
                name: preset.fileName,
                userAgent: nil
            )
        }
    }
}
