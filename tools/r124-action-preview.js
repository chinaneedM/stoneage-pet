"use strict";

const r124Actions = (() => {
    const rows = new Map(Object.entries(JSON.parse(document.getElementById("r124-motion-data").textContent)));
    const timers = new Set();
    const labels = {
        EFFECT_LIKE: "旧预览呈现特效，已从姿态栏排除。",
        PLANAR_PREVIEW: "旧预览呈现斜条图形，已从姿态栏排除。",
        CREATURE_LIKE_CANDIDATE: "台湾 8.5 动作候选，原客户端图号绑定待核。",
        EGG_OR_CONTAINER_SEQUENCE: "蛋形容器动作，游戏内用途待核。",
    };

    function element(parent, tag, text = "") {
        const node = document.createElement(tag);
        node.textContent = text;
        parent.append(node);
        return node;
    }

    function draw(key, card) {
        const row = rows.get(key);
        if (!row) return;
        const panel = element(card, "section");
        panel.className = "r124-motion";
        panel.dataset.carrier = key;
        if (row.selected_kind === "EFFECT_LIKE" || row.selected_kind === "PLANAR_PREVIEW") {
            element(panel, "p", "图号 " + row.selected_graphic + " · " + labels[row.selected_kind]);
        }

        if (!row.candidates.length) {
            element(panel, "p", "本客户端的宠物动作待核。");
            for (const taiwanKey of row.taiwan_keys) {
                const link = element(panel, "a", "台湾 8.5 候选 · " + taiwanKey.split(":")[1]);
                link.href = "START-R124-ACTIONS.html#id=" + encodeURIComponent(taiwanKey);
            }
            return;
        }

        const choiceLabel = element(panel, "label", "候选图号 ");
        const choice = element(choiceLabel, "select");
        for (const [i, candidate] of row.candidates.entries()) {
            const name = candidate.kind === "EGG_OR_CONTAINER_SEQUENCE" ? "蛋形容器" : "台湾 8.5 候选";
            element(choice, "option", name + " " + candidate.graphic).value = i;
        }
        const directionLabel = element(panel, "label", "方向 ");
        const direction = element(directionLabel, "select");
        const image = element(panel, "img");
        const info = element(panel, "p");
        const frameLabel = element(panel, "small");
        const error = element(panel, "p", "本地动作帧缺失。");
        error.hidden = true;
        image.addEventListener("error", () => { error.hidden = false; });
        image.addEventListener("load", () => { error.hidden = true; });
        const back = element(panel, "button", "上一帧");
        const next = element(panel, "button", "下一帧");
        const play = element(panel, "button", "播放预览");
        back.type = next.type = play.type = "button";

        let timer = null;
        let frame = 0;
        let paths;

        function stop() {
            if (timer !== null) {
                clearInterval(timer);
                timers.delete(stop);
                timer = null;
            }
            play.textContent = "播放预览";
        }

        function showFrame() {
            image.src = paths[frame];
            frameLabel.textContent = "帧 " + (frame + 1) + " / " + paths.length;
        }

        function selectDirection() {
            stop();
            frame = 0;
            const candidate = row.candidates[choice.value];
            paths = candidate.directions[direction.value];
            image.alt = "图号 " + candidate.graphic + " · 方向 " + direction.value;
            showFrame();
        }

        function selectGraphic() {
            const candidate = row.candidates[choice.value];
            direction.replaceChildren();
            for (const directionId of Object.keys(candidate.directions)) {
                element(direction, "option", directionId).value = directionId;
            }
            const missing = candidate.missing_directions || [];
            info.textContent = "原动作编号 " + candidate.action + " · " + labels[candidate.kind]
                + (missing.length ? " 方向 " + missing.join("、") + " 暂无预览。" : "");
            selectDirection();
        }

        function advance(step) {
            frame = (frame + step + paths.length) % paths.length;
            showFrame();
        }

        back.onclick = () => { stop(); advance(-1); };
        next.onclick = () => { stop(); advance(1); };
        play.onclick = () => {
            if (timer !== null) return stop();
            timer = setInterval(() => advance(1), 180);
            timers.add(stop);
            play.textContent = "暂停";
        };
        direction.onchange = selectDirection;
        choice.onchange = selectGraphic;
        selectGraphic();
    }

    function stop() {
        for (const stopPreview of timers) stopPreview();
    }

    window.addEventListener("pagehide", stop);
    return {has: key => rows.has(key), draw, stop};
})();
