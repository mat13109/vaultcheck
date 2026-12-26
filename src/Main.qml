import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Material
import QtQuick.Layouts

ApplicationWindow {
    id: win
    width: 940
    height: 680
    minimumWidth: Math.max(690, 54 * theme.textSize)
    minimumHeight: Math.max(540, 43 * theme.textSize)
    font.pixelSize: theme.textSize + 2
    visible: true
    title: "Vaultcheck"
    color: theme.background
    Material.theme: theme.light ? Material.Light : Material.Dark
    Material.accent: theme.accent
    Material.background: theme.background
    Material.foreground: theme.foreground
    readonly property bool rtl: Qt.application.layoutDirection === Qt.RightToLeft
    readonly property color panel: Qt.tint(theme.background, Qt.alpha(theme.foreground, 0.055))
    readonly property color edge: Qt.alpha(theme.foreground, 0.20)
    readonly property color secondary: Qt.alpha(theme.foreground, 0.84)
    readonly property var report: backend.report
    onActiveChanged: if (!active) backend.hideName()
    readonly property bool ready: report.rows !== undefined
    readonly property bool idle: !ready && !backend.busy
    readonly property bool typing: search.activeFocus
    readonly property var rows: ready ? report.rows : []
    readonly property var settled: backend.settled
    readonly property var openRows: rows.filter(r => !settled[r.ref])
    readonly property var groups: [
        openRows.filter(r => r.priority > 0),
        openRows.filter(r => r.exact > 0).sort((a,b) => a.exact - b.exact),
        openRows.filter(r => r.similar > 0).sort((a,b) => a.similar - b.similar),
        openRows.filter(r => r.weak),
        openRows.filter(r => r.hits > 0),
        rows,
        rows.filter(r => settled[r.ref])
    ]
    property int category: 0
    readonly property var titles: [qsTr("Review"), qsTr("Reused"), qsTr("Similar"), qsTr("Weak"),
        qsTr("Exposed"), qsTr("All"), qsTr("Settled")]
    readonly property var times: [qsTr("Under 1 sec"), qsTr("Under 1 min"), qsTr("Under 1 hour"),
        qsTr("Under 1 day"), qsTr("Under 1 year"), qsTr("1 year or more")]
    readonly property var reasons: ({
        veryShort: qsTr("Under 8 characters"), short: qsTr("Under 15 characters"),
        weak: qsTr("Easy to guess"), fair: qsTr("Moderate strength"), blank: qsTr("Whitespace only"),
        dictionary: qsTr("Common word or name"), date: qsTr("Date pattern"), regex: qsTr("Year pattern"),
        spatial: qsTr("Keyboard pattern"), repeat: qsTr("Repetition"), sequence: qsTr("Sequence"),
        history: qsTr("In password history"), context: qsTr("Contains account or site text"),
        long: qsTr("Score uses first 72 characters"), unscored: qsTr("Strength unavailable")
    })
    function details(row) {
        let parts = []
        if (row.hits > 0) parts.push(qsTr("Seen in leaks × %1").arg(row.hits.toLocaleString(Qt.locale(), 'f', 0)))
        if (report.online && row.hits < 0) parts.push(qsTr("Breach check failed"))
        if (row.exact) parts.push(qsTr("Reuse group %1").arg(row.exact))
        if (row.similar) parts.push(qsTr("Similar group %1").arg(row.similar))
        for (const reason of row.reasons) parts.push(win.reasons[reason])
        return parts.length ? parts.join("  ·  ") : qsTr("No flags")
    }
    function reset() {
        list.anchorIndex = -1
        search.text = ""
        names.checked = true
        online.checked = false
        category = 0
        list.positionViewAtBeginning()
        root.forceActiveFocus()
    }
    function start(urls) {
        const network = online.checked && win.idle
        reset()
        backend.scan(urls, network)
    }
    function closeReport() {
        reset()
        backend.clear()
    }
    Connections {
        target: backend
        function onPicked(urls) { win.start(urls) }
    }
    Shortcut { sequence: "Ctrl+O"; enabled: win.idle && !help.visible; onActivated: backend.choose() }
    Shortcut { sequence: "Space"; enabled: win.idle && !help.visible && root.activeFocus; onActivated: backend.choose() }
    Shortcut { sequence: "T"; enabled: win.idle && !help.visible; onActivated: testButton.clicked() }
    Shortcut { sequence: "Ctrl+F"; enabled: win.ready && !help.visible; onActivated: search.forceActiveFocus() }
    Shortcut { sequence: "Ctrl+Q"; onActivated: Qt.quit() }
    Shortcut { sequence: "Q"; enabled: !win.typing; onActivated: Qt.quit() }
    Shortcut { sequence: "?"; enabled: !win.typing; onActivated: help.visible ? help.close() : help.open() }
    Shortcut { sequence: "F1"; onActivated: help.visible ? help.close() : help.open() }
    Shortcut {
        sequence: "Escape"
        enabled: !help.visible
        onActivated: {
            if (backend.revealed.ref) backend.hideName()
            else if (win.typing) { search.text = ""; root.forceActiveFocus() }
            else if (!backend.saving) win.closeReport()
        }
    }

    component ActionButton: Button {
        id: action
        highlighted: true
        Material.roundedScale: theme.radius
        horizontalPadding: 26
        contentItem: Label {
            text: action.text
            color: theme.accentForeground
            font.bold: true
            horizontalAlignment: Text.AlignHCenter
            verticalAlignment: Text.AlignVCenter
        }
    }
    component Note: Label {
        color: win.secondary
        wrapMode: Text.Wrap
        textFormat: Text.PlainText
        Layout.fillWidth: true
    }
    Item {
        id: root
        anchors.fill: parent
        focus: true
        LayoutMirroring.enabled: win.rtl
        LayoutMirroring.childrenInherit: true
        ColumnLayout {
            anchors.fill: parent
            anchors.margins: Math.max(20, Math.min(42, win.width * 0.04))
            spacing: 14
            RowLayout {
                spacing: 12
                Image { source: "qrc:/vaultcheck.svg"; sourceSize.width: 36; sourceSize.height: 36 }
                Label { text: "Vaultcheck"; font.bold: true; font.pixelSize: 22 }
                Item { Layout.fillWidth: true }
                Label {
                    visible: !backend.busy
                    color: theme.accent
                    text: backend.saving ? qsTr("Saving…") : backend.demo ? qsTr("Self-test passed · sample data") :
                        (win.ready ? (win.report.online ? qsTr("Online check") : qsTr("Offline scan")) :
                         (online.checked ? qsTr("Online check") : qsTr("Offline scan")))
                }
                Button {
                    text: qsTr("Help")
                    flat: true
                    onClicked: help.open()
                }
                Button {
                    visible: win.ready
                    enabled: !backend.saving
                    objectName: "clear"
                    text: qsTr("Clear")
                    onClicked: win.closeReport()
                }
            }
            Rectangle { Layout.fillWidth: true; implicitHeight: 1; color: win.edge }
            ColumnLayout {
                visible: win.idle
                Layout.fillWidth: true
                Layout.fillHeight: true
                Layout.maximumWidth: 670
                Layout.alignment: Qt.AlignHCenter
                spacing: 12
                Item { Layout.fillHeight: true; Layout.maximumHeight: 75 }
                Label {
                    text: qsTr("Check your Bitwarden passwords")
                    font.pixelSize: win.width > 760 ? 28 : 23
                    font.bold: true
                    wrapMode: Text.Wrap
                    horizontalAlignment: Text.AlignHCenter
                    Layout.fillWidth: true
                }
                Note {
                    text: qsTr("Find reused, similar and weak passwords across one or more exports.")
                    horizontalAlignment: Text.AlignHCenter
                }
                Rectangle {
                    Layout.fillWidth: true
                    Layout.topMargin: 8
                    implicitHeight: picker.implicitHeight + 44
                    radius: theme.radius
                    color: drop.containsDrag ? Qt.alpha(theme.accent, 0.14) : win.panel
                    border.color: drop.containsDrag ? theme.accent : win.edge
                    ColumnLayout {
                        id: picker
                        anchors.centerIn: parent
                        width: parent.width - 32
                        spacing: 9
                        ActionButton {
                            objectName: "pick"
                            Layout.alignment: Qt.AlignHCenter
                            text: qsTr("Choose exports")
                            onClicked: backend.choose()
                        }
                        Note {
                            text: qsTr("Or drop unencrypted JSON, CSV or ZIP files here")
                            horizontalAlignment: Text.AlignHCenter
                        }
                    }
                }
                Note {
                    visible: backend.error.length > 0
                    objectName: "error"
                    color: theme.colors.red
                    text: backend.error
                    horizontalAlignment: Text.AlignHCenter
                }
                CheckBox {
                    id: online
                    objectName: "online"
                    Layout.alignment: Qt.AlignHCenter
                    text: qsTr("Also check Have I Been Pwned online")
                }
                Note {
                    text: online.checked ?
                        qsTr("For this scan only, send the first five characters of each password hash to Have I Been Pwned. The service can see your IP address.") :
                        qsTr("Files stay on this device. No reports are saved. Delete plaintext exports after use.")
                    horizontalAlignment: Text.AlignHCenter
                }
                Item { Layout.fillHeight: true }
                Button {
                    id: testButton
                    objectName: "selfTest"
                    Layout.alignment: Qt.AlignHCenter
                    flat: true
                    text: qsTr("Run offline self-test")
                    onClicked: { win.reset(); backend.test() }
                }
            }
            ColumnLayout {
                visible: backend.busy
                Layout.fillHeight: true
                Layout.alignment: Qt.AlignHCenter
                Layout.preferredWidth: 420
                spacing: 20
                Item { Layout.fillHeight: true }
                Label {
                    Layout.alignment: Qt.AlignHCenter
                    font.bold: true
                    text: backend.stage === "similar" ? qsTr("Comparing passwords") :
                        backend.stage === "strength" ? qsTr("Checking strength") :
                        backend.stage === "breach" ? qsTr("Checking Have I Been Pwned") : qsTr("Reading exports")
                }
                ProgressBar {
                    Layout.fillWidth: true
                    indeterminate: backend.stage === "reading"
                    value: backend.fraction
                }
                Button { Layout.alignment: Qt.AlignHCenter; text: qsTr("Cancel"); onClicked: win.closeReport() }
                Item { Layout.fillHeight: true }
            }
            ColumnLayout {
                visible: win.ready
                Layout.fillWidth: true
                Layout.fillHeight: true
                spacing: 10
                Note {
                    color: theme.foreground
                    font.bold: true
                    font.pixelSize: 17
                    text: win.ready ? qsTr("Logins checked %1   ·   Distinct passwords %2   ·   Empty logins skipped %3")
                        .arg(win.rows.length).arg(win.report.distinct).arg(win.report.skipped) +
                        (win.report.excluded ? qsTr("   ·   Recycle Bin skipped %1").arg(win.report.excluded) : "") : ""
                }
                Note {
                    visible: win.ready && win.report.files > 1
                    text: qsTr("References show file and item numbers. Overlapping exports can repeat the same account.")
                }
                Note {
                    visible: win.ready && win.report.unchecked > 0
                    color: theme.colors.red
                    text: qsTr("Incomplete breach check. Passwords still unchecked %1. Retry later.").arg(win.report.unchecked || 0)
                }
                Note {
                    visible: backend.temporary
                    color: theme.colors.red
                    text: qsTr("Saved choices unavailable. Changes apply to this scan only. Check your keyring and local storage.")
                }
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 7
                    Repeater {
                        model: win.titles.length
                        delegate: Button {
                            id: tab
                            required property int index
                            objectName: "category" + index
                            visible: index !== 4 || !!win.report.online
                            Layout.fillWidth: true
                            Layout.preferredWidth: 1
                            Layout.minimumWidth: 0
                            implicitHeight: 68
                            onClicked: { list.anchorIndex = -1; win.category = index; list.positionViewAtBeginning() }
                            background: Rectangle {
                                color: win.category === tab.index ? Qt.alpha(theme.accent, 0.15) : win.panel
                                border.color: parent.activeFocus || win.category === tab.index ? theme.accent : win.edge
                                radius: theme.radius
                            }
                            contentItem: ColumnLayout {
                                spacing: 1
                                Label {
                                    Layout.alignment: Qt.AlignHCenter
                                    text: win.groups[tab.index].length
                                    font.bold: true
                                    font.pixelSize: 19
                                }
                                Label {
                                    Layout.alignment: Qt.AlignHCenter
                                    text: win.titles[tab.index]
                                    color: win.category === tab.index ? theme.accent : win.secondary
                                }
                            }
                        }
                    }
                }
                RowLayout {
                    TextField {
                        id: search
                        objectName: "search"
                        Layout.fillWidth: true
                        placeholderText: names.checked ? qsTr("Filter by item name or number") : qsTr("Filter by item number")
                        onTextChanged: { list.anchorIndex = -1; list.positionViewAtBeginning() }
                    }
                    CheckBox {
                        id: names
                        objectName: "showNames"
                        checked: true
                        text: qsTr("Show item names")
                        onToggled: { backend.hideName(); search.clear() }
                    }
                }
                ListView {
                    id: list
                    objectName: "items"
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    clip: true
                    spacing: 2
                    // Replacing a filtered array resets ListView to the top. Keep the
                    // first visible row in place while working through a long report.
                    property int anchorIndex: -1
                    property real anchorOffset: 0
                    function changeSettlement(ref, value) {
                        anchorIndex = indexAt(width / 2, contentY + spacing + 1)
                        const first = itemAtIndex(anchorIndex)
                        anchorOffset = first ? contentY - first.y : 0
                        backend.setSettled(ref, value)
                    }
                    onModelChanged: {
                        backend.hideName()
                        if (anchorIndex < 0) return
                        const target = anchorIndex
                        anchorIndex = -1
                        forceLayout()
                        if (count) {
                            positionViewAtIndex(Math.min(target, count - 1), ListView.Beginning)
                            if (!atYEnd) contentY += anchorOffset
                        }
                    }
                    model: win.groups[win.category].filter(r =>
                        r.ref.includes(search.text.trim()) ||
                        (names.checked && r.title.toLowerCase().includes(search.text.trim().toLowerCase())))
                    ScrollBar.vertical: ScrollBar {}
                    delegate: Rectangle {
                        id: result
                        required property var modelData
                        required property int index
                        readonly property var row: modelData
                        readonly property bool isSettled: !!win.settled[row.ref]
                        readonly property bool revealing: names.checked && backend.revealed.ref === row.ref
                        width: list.width - 10
                        height: line.implicitHeight + 22
                        color: index % 2 === 0 ? win.panel : "transparent"
                        radius: theme.radius
                        RowLayout {
                            id: line
                            anchors.verticalCenter: parent.verticalCenter
                            width: parent.width - 28
                            anchors.horizontalCenter: parent.horizontalCenter
                            spacing: 12
                            Rectangle {
                                implicitWidth: 8
                                implicitHeight: 8
                                radius: 4
                                color: row.priority === 2 ? theme.colors.red : row.priority ? theme.colors.yellow : theme.colors.green
                            }
                            Label {
                                text: "#" + row.ref
                                color: win.secondary
                            }
                            ColumnLayout {
                                spacing: 4
                                Layout.fillWidth: true
                                Layout.minimumWidth: 0
                                Label {
                                    objectName: "title" + result.row.ref
                                    Layout.fillWidth: true
                                    Layout.minimumWidth: 0
                                    font.bold: true
                                    textFormat: Text.PlainText
                                    text: !names.checked ? qsTr("Private item") :
                                        (result.revealing && backend.revealed.title) || row.title || qsTr("Unnamed item")
                                    wrapMode: Text.Wrap
                                }
                                Note { text: win.details(row) }
                                Button {
                                    objectName: "reveal" + result.row.ref
                                    visible: names.checked && !!result.row.masked
                                    flat: true
                                    horizontalPadding: 8
                                    Material.foreground: theme.accent
                                    Material.roundedScale: theme.radius
                                    text: result.revealing ? qsTr("Hide name") : qsTr("Reveal name")
                                    Accessible.name: text + " #" + result.row.ref
                                    ToolTip.visible: hovered && !result.revealing && visible
                                    ToolTip.delay: 400
                                    ToolTip.text: qsTr("This name contains text that matches a current or old password.")
                                    onClicked: result.revealing ? backend.hideName() : backend.revealName(result.row.ref)
                                }
                                Note {
                                    visible: result.revealing && backend.revealed.title === ""
                                    text: qsTr("Could not verify the name. Rescan the original export.")
                                    color: theme.colors.red
                                }
                            }
                            ColumnLayout {
                                spacing: 4
                                Label {
                                    Layout.alignment: Qt.AlignRight
                                    text: row.score < 0 ? "—" : qsTr("Strength %1/4").arg(row.score)
                                }
                                Label {
                                    visible: row.estimate >= 0
                                    Layout.alignment: Qt.AlignRight
                                    color: win.secondary
                                    text: row.estimate < 0 ? "" : qsTr("Est. %1").arg(win.times[row.estimate])
                                }
                            }
                            Button {
                                objectName: "settle" + result.row.ref
                                enabled: !backend.saving
                                text: result.isSettled ? qsTr("Restore") : qsTr("Settle")
                                Accessible.name: text + " #" + result.row.ref
                                flat: true
                                Material.foreground: theme.accent
                                Material.roundedScale: theme.radius
                                onClicked: list.changeSettlement(result.row.ref, !result.isSettled)
                            }
                        }
                    }
                    Note {
                        anchors.centerIn: parent
                        width: parent.width - 32
                        horizontalAlignment: Text.AlignHCenter
                        visible: list.count === 0
                        text: search.text.length ? qsTr("No matching items") :
                            win.category === 6 ? qsTr("Use Settle on a login to move it here.") : qsTr("No findings in this category")
                    }
                }
                Note {
                    text: (win.category === 6 ? qsTr("Settled logins are still checked. Restore brings them back to the relevant tabs.") :
                        qsTr("Start with exposed, reused and weak passwords. Generate a different password for each account.")) +
                        (backend.demo ? "" : " " + qsTr("Delete plaintext exports when finished."))
                }
            }
        }
        DropArea {
            id: drop
            anchors.fill: parent
            enabled: win.idle && !help.visible
            keys: ["text/uri-list"]
            onDropped: event => { if (event.hasUrls) { win.start(event.urls); event.acceptProposedAction() } }
        }
    }
    Popup {
        id: help
        objectName: "help"
        anchors.centerIn: Overlay.overlay
        modal: true
        focus: true
        padding: 26
        width: Math.min(620, win.width - 48)
        background: Rectangle { color: theme.background; border.color: win.edge; radius: theme.radius }
        ColumnLayout {
            width: help.availableWidth
            spacing: 10
            LayoutMirroring.enabled: win.rtl
            LayoutMirroring.childrenInherit: true
            Label { text: qsTr("Reading your results"); font.bold: true; font.pixelSize: 21 }
            Note { text: qsTr("Numbers identify items in export order. Reuse means an exact match. Similarity groups can link variations indirectly. Verify them before making changes.") }
            Note { text: qsTr("Strength uses zxcvbn from 0 to 4. Scores below 3, repetition and very short passwords count as weak. Review also flags lengths below 15 and matches in exported history.") }
            Note { text: qsTr("Times are rough zxcvbn estimates at 10,000 guesses per second. Actual risk depends on how each service protects passwords.") }
            Note { text: qsTr("Breach checks are optional. A match means this password has appeared in a leak. It cannot identify which account was exposed.") }
            Note { text: qsTr("Settle hides a login from the findings tabs until its password changes. Use Restore in Settled or All. Choices stay on this device.") }
            Note { text: qsTr("Recycle Bin folders and their subfolders are always skipped.") }
            Note { text: qsTr("Ctrl+O  Choose files     T  Self-test     Ctrl+F  Filter     F1  Help") }
            Note { text: qsTr("Esc  Clear or cancel     Ctrl+Q  Quit") }
            Button { Layout.alignment: Qt.AlignRight; text: qsTr("Close"); onClicked: help.close() }
        }
    }
}
