// LAN Scanner - derived from Angry IP Scanner (https://angryip.org). Licensed under GPLv2, see LICENSE.
package lanscan.android;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Path;
import android.view.View;

import lanscan.SystemType;

/** The logo of the system that a device probably runs, in the colour of the text. */
final class LogoView extends View {
	private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
	private final Path path = new Path();

	LogoView(Context context) {
		super(context);
	}

	void show(SystemType type, int color) {
		path.reset();
		path.setFillType(Path.FillType.EVEN_ODD);
		type.draw(new SystemType.Outline() {
			@Override public void move(float x, float y) { path.moveTo(x, y); }
			@Override public void line(float x, float y) { path.lineTo(x, y); }
			@Override public void curve(float x1, float y1, float x2, float y2, float x, float y) { path.cubicTo(x1, y1, x2, y2, x, y); }
			@Override public void close() { path.close(); }
		});
		paint.setColor(color);
		if (type == SystemType.UNKNOWN) paint.setAlpha(100);
		invalidate();
	}

	@Override protected void onDraw(Canvas canvas) {
		canvas.scale(getWidth() / 24f, getHeight() / 24f);
		canvas.drawPath(path, paint);
	}
}
