#!/usr/bin/env python3
"""Render the Portuguese demo in 720p60 from recorded Web and live LAB receipts."""

from functools import lru_cache
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from PIL import Image, ImageDraw, ImageFont


ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / 'vercel-app/public/demo'
SIZE = (1280, 720)
FPS = 60
BG = '#101413'
PANEL = '#141b18'
LINE = '#33413a'
INK = '#f1f7f2'
MUTED = '#aac0b2'
ACCENT = '#a3f4ae'
RISK = '#eeaa99'
FONT_DIR = Path('/usr/share/fonts/truetype/dejavu')


@lru_cache
def font(size, mono=False):
    family = 'DejaVuSansMono.ttf' if mono else 'DejaVuSans-Bold.ttf' if size >= 27 else 'DejaVuSans.ttf'
    return ImageFont.truetype(str(FONT_DIR / family), size)


def run(command):
    return subprocess.check_output(command, cwd=ROOT, text=True)


def ffmpeg(*args):
    subprocess.run(['ffmpeg', '-hide_banner', '-loglevel', 'error', '-y', *map(str, args)], check=True)


def wrap(text, width, face):
    lines = ['']
    for word in text.split():
        candidate = f'{lines[-1]} {word}'.strip()
        if face.getlength(candidate) > width and lines[-1]:
            lines.append(word)
        else:
            lines[-1] = candidate
    return '\n'.join(lines)


def background(chapter, heading, detail):
    canvas = Image.new('RGB', SIZE, BG)
    pen = ImageDraw.Draw(canvas)
    for x in range(0, SIZE[0], 40):
        pen.line((x, 68, x, 646), fill='#17201c')
    for y in range(68, 646, 40):
        pen.line((0, y, 1280, y), fill='#17201c')
    pen.line((56, 68, 1224, 68), fill=LINE)
    pen.text((56, 24), 'SCRIPTKITTY LIVE', ACCENT, font=font(19, mono=True))
    pen.text((1224, 24), 'PAYMENTS LAB', MUTED, font=font(19, mono=True), anchor='ra')
    pen.text((56, 138), chapter, ACCENT, font=font(20, mono=True))
    face = font(49)
    title = wrap(heading, 490, face)
    pen.multiline_text((56, 182), title, INK, font=face, spacing=7)
    bottom = pen.multiline_textbbox((56, 182), title, font=face, spacing=7)[3]
    pen.multiline_text((56, bottom + 27), wrap(detail, 454, font(24)), MUTED, font=font(24), spacing=9)
    pen.text((56, 668), 'DEMONSTRAÇÃO TÉCNICA  /  DADOS SINTÉTICOS', MUTED, font=font(16, mono=True))
    return canvas


def render(target, seconds, make_frame):
    command = ['ffmpeg', '-hide_banner', '-loglevel', 'error', '-y', '-f', 'rawvideo', '-pix_fmt', 'rgb24',
               '-s', '1280x720', '-r', str(FPS), '-i', '-', '-an', '-c:v', 'libx264', '-threads', '4',
               '-preset', 'veryfast', '-crf', '21', '-pix_fmt', 'yuv420p', str(target)]
    with subprocess.Popen(command, stdin=subprocess.PIPE) as writer:
        for frame in range(seconds * FPS):
            canvas = make_frame(frame / FPS)
            pen = ImageDraw.Draw(canvas)
            pen.line((56, 643, 1224, 643), fill=LINE, width=2)
            pen.line((56, 643, 56 + 1168 * frame / (seconds * FPS), 643), fill=ACCENT, width=2)
            writer.stdin.write(canvas.tobytes())
        writer.stdin.close()
        if writer.wait():
            raise RuntimeError(f'Could not render {target.name}')


def terminal(chapter, heading, detail, lines):
    base = background(chapter, heading, detail)
    pen = ImageDraw.Draw(base)
    pen.rounded_rectangle((560, 122, 1224, 594), radius=10, fill=PANEL, outline=LINE)
    pen.text((586, 143), 'TERMINAL · EXECUÇÃO LOCAL', ACCENT, font=font(17, mono=True))
    pen.line((582, 181, 1200, 181), fill=LINE)

    def frame(time):
        canvas = base.copy()
        pen = ImageDraw.Draw(canvas)
        y = 208
        for start, line, color in lines:
            if time >= start:
                count = min(len(line), int((time - start) * 45) + 1)
                pen.text((586, y), line[:count], color, font=font(20, mono=True))
            y += 38
        if int(time * 2) % 2 == 0:
            pen.rectangle((586, y + 3, 597, y + 21), fill=ACCENT)
        return canvas

    return frame


def tracks(chapter, heading, detail, phase, statuses):
    base = background(chapter, heading, detail)
    pen = ImageDraw.Draw(base)
    pen.rounded_rectangle((560, 122, 1224, 594), radius=10, fill=PANEL, outline=LINE)
    pen.text((585, 155), 'SESSÃO OBSERVADA', MUTED, font=font(17, mono=True))
    labels = ('Sessão', 'Honeypot', 'Política', 'Contenção')
    x_coords = (657, 813, 969, 1125)
    for index, (x, label) in enumerate(zip(x_coords, labels)):
        edge = ACCENT if index <= phase else LINE
        pen.rounded_rectangle((x - 66, 226, x + 66, 292), radius=7, fill=BG, outline=edge)
        pen.text((x, 244), label, INK, font=font(18), anchor='ma')
        if index < 3:
            pen.line((x + 66, 259, x_coords[index + 1] - 66, 259), fill=edge, width=2)
        if statuses[index]:
            color = RISK if '429' in statuses[index] or '403' in statuses[index] else ACCENT
            pen.text((x, 316), statuses[index], color, font=font(19, mono=True), anchor='ma')

    pen.line((585, 383, 1200, 383), fill=LINE)
    pen.text((585, 418), 'TRÁFEGO LEGÍTIMO', MUTED, font=font(17, mono=True))
    pen.text((585, 475), 'Cliente ativo', INK, font=font(22))
    pen.line((750, 489, 1040, 489), fill=ACCENT, width=2)
    pen.text((1065, 475), 'HTTP 200', ACCENT, font=font(22, mono=True))

    def frame(time):
        canvas = base.copy()
        pen = ImageDraw.Draw(canvas)
        progress = (time % 3) / 3
        x = 750 + progress * 290
        pen.ellipse((x - 6, 483, x + 6, 495), fill=ACCENT)
        if phase > 0:
            x = x_coords[phase - 1] + 70 + progress * 16
            pen.ellipse((x - 4, 255, x + 4, 263), fill=ACCENT)
        return canvas

    return frame


def main():
    cli = json.loads(run(['node', 'apps/cli/dist/index.js', 'chainbreak', 'payments-lab/unsafe-rollout', '--db', ':memory:', '--remediate', '--json']))
    mcp = json.loads(run(['node', 'scripts/verify-chainbreak-http.mjs']))
    runtime = json.loads(run(['node', 'scripts/demo-runtime-defense.mjs', '--json']))
    proof = cli['remediation']['verification']
    http = {item['event']: f"HTTP {item['httpStatus']}" for item in runtime['trace']}

    with TemporaryDirectory(prefix='scriptkitty-film-') as directory:
        folder = Path(directory)
        scenes = []

        def scene(seconds, painter):
            path = folder / f'{len(scenes):02}.mp4'
            render(path, seconds, painter)
            scenes.append(path)

        scene(10, tracks('SCRIPTKITTY LIVE', 'Segurança do PR à operação',
                         'Uma permissão abre uma rota. A correção fecha a rota. A defesa continua com o serviço em execução.',
                         3, ('', '', '', '')))

        web = folder / '01.mp4'
        ffmpeg('-i', DEMO / 'scriptkitty-produto.mp4', '-t', 20, '-an', '-vf',
               'scale=1152:720,pad=1280:720:64:0:0x101413,fps=60,setsar=1', '-c:v', 'libx264',
               '-threads', 4, '-preset', 'veryfast', '-crf', 21, '-pix_fmt', 'yuv420p', web)
        scenes.append(web)

        scene(18, terminal('CLI', 'Prove a correção', 'A remoção é avaliada em uma cópia da política. O PR segue para revisão humana.', [
            (0, '$ npm run cli -- chainbreak … --remediate', ACCENT),
            (2, f"Achado        {cli['analysis']['paths'][0]['status']}", RISK),
            (4, f"Remoção       {proof['remainingPaths']} rotas restantes", INK),
            (6, f"Rotas         {proof['beforePaths']} → {proof['remainingPaths']}", ACCENT),
            (8, f"Fluxos        {proof['preservedOperations']}/{proof['operations']} preservados", ACCENT),
            (10, f"Verificação   {proof['status']}", ACCENT),
            (12, 'Decisão       revisão humana pendente', MUTED),
        ]))

        scene(18, terminal('MCP', 'A mesma prova para agentes', 'Um cliente MCP consulta a análise recuperada do SQLite após reiniciar o servidor.', [
            (0, '$ node scripts/verify-chainbreak-http.mjs', ACCENT),
            (2, f"Transporte    {mcp['transport']}", INK),
            (4, f"Análise       {mcp['analysisId']}", INK),
            (6, f"Persistência  {'recuperada' if mcp['retrievedAfterRestart'] else 'indisponível'}", ACCENT),
            (8, f"Tenant        {mcp['denied']['crossTenant']}", RISK),
            (10, f"Mitigação     {mcp['verification']['status']}", ACCENT),
            (12, 'Aprovação     decisão humana pendente', MUTED),
        ]))

        scene(9, tracks('RUNTIME · HONEYPOT', 'Receba o primeiro sinal', 'A isca HTTP isolada responde com dados fictícios. Uma visita isolada mantém a sessão sem restrição.',
                        1, ('', http['DECOY_SERVED'], '', '')))
        scene(9, tracks('RUNTIME · CORRELAÇÃO', 'Confirme pela política', 'A recusa da aplicação se soma à visita à isca na mesma sessão. O guard correlaciona os dois eventos.',
                        2, ('', http['DECOY_SERVED'], http['VERIFIED_POLICY_DENY'], '')))
        scene(9, tracks('RUNTIME · CONTENÇÃO', 'Restrinja a sessão', f"O próximo pedido recebe {http['TEMPORARY_BLOCK']} por {runtime['blockSeconds']} segundos. Outro cliente e outro tenant continuam com acesso.",
                        3, ('', http['DECOY_SERVED'], http['VERIFIED_POLICY_DENY'], http['TEMPORARY_BLOCK'])))
        scene(9, tracks('RUNTIME · EXPIRAÇÃO', 'Retome o acesso', 'Ao fim da janela, a sessão volta a receber HTTP 200. A restrição do laboratório tem prazo definido.',
                        3, ('', '', '', http['BLOCK_EXPIRED'])))

        scene(8, tracks('SCRIPTKITTY LIVE', 'Da análise à contenção', 'Web para inspecionar. CLI para verificar. MCP para integrar. Runtime para conter em laboratório.',
                        3, ('', '', '', '')))

        playlist = folder / 'concat.txt'
        playlist.write_text(''.join(f"file '{path.as_posix()}'\n" for path in scenes))
        target = DEMO / 'scriptkitty-runtime.mp4'
        ffmpeg('-f', 'concat', '-safe', '0', '-i', playlist, '-c', 'copy', '-movflags', '+faststart', target)
        ffmpeg('-ss', 77, '-i', target, '-frames:v', 1, '-quality', 86, DEMO / 'scriptkitty-runtime.webp')
        print(target.relative_to(ROOT))


if __name__ == '__main__':
    main()
